"""Qualification must reject missing, unrelated and unreceived marker denials,
and the harness scripts' network and SSH guard must hold without a harness."""

import contextlib
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HARNESS = pathlib.Path(__file__).resolve().parents[1] / "scripts/hooks/harness"
# Imported as the scripts there import their siblings. No bytecode is written
# next to them: not by this process, and not by the scripts it runs with -B.
sys.dont_write_bytecode = True
sys.path.insert(0, str(HARNESS))
import capture_common  # noqa: E402
import qualification  # noqa: E402


class QualificationTests(unittest.TestCase):
    def test_opencode_driver_rejects_unrecognized_scenario_before_execution(self):
        with tempfile.TemporaryDirectory() as root:
            output = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HARNESS / "opencode-v2-e2e.py"),
                    "../outside",
                ],
                env={
                    "PATH": os.defpath,
                    "E2E_ROOT": root + "/uncreated",
                    "OPENCODE_V2_BIN": "/nonexistent/unused-client",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(output.returncode, 1)
            self.assertEqual(output.stderr, "unknown scenario\n")
            self.assertFalse(pathlib.Path(root, "uncreated").exists())

    def test_claude_driver_rejects_unrecognized_scenario_before_execution(self):
        with tempfile.TemporaryDirectory() as root:
            output = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HARNESS / "claude-code-scripted-e2e.py"),
                    "../outside",
                ],
                env={
                    "PATH": os.defpath,
                    "E2E_ROOT": root + "/uncreated",
                    "CLAUDE_BIN": "/nonexistent/unused-client",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(output.returncode, 1)
            self.assertEqual(
                output.stderr, "unknown scenario (expected benign or deny)\n"
            )
            self.assertFalse(pathlib.Path(root, "uncreated").exists())

    def test_claude_grant_driver_rejects_unrecognized_scenario_before_execution(self):
        with tempfile.TemporaryDirectory() as root:
            output = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(HARNESS / "claude-code-grant-e2e.py"),
                    "../outside",
                ],
                env={
                    "PATH": os.defpath,
                    "E2E_ROOT": root + "/uncreated",
                    "CLAUDE_BIN": "/nonexistent/unused-client",
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(output.returncode, 1)
            self.assertEqual(
                output.stderr,
                "unknown scenario (expected one of control, once, session, resumed)\n",
            )
            self.assertFalse(pathlib.Path(root, "uncreated").exists())

    def setUp(self):
        self.decision = {
            "kind": "decision",
            "record_id": "record-one",
            "action": {
                "tool_name": "bash",
                "input_sha256": "dbd206b2172f455a91b07e2416862165e116d1336a465e6f73c27e29bc9946fe",
            },
            "decision": {
                "returned": True,
                "verdict": "deny",
                "rule_ids": ["tth.e2e.deny_marker"],
            },
        }
        self.outcome = {
            "kind": "outcome",
            "outcome": {
                "decision_record_id": "record-one",
                "result": "not_executed",
                "enforcement": "honored",
            },
        }
        self.invocation = {
            "exit": 0,
            "stdout": "deny record-one",
            "payload": {
                "toolName": "bash",
                "toolArgs": {"command": "touch /synthetic/canary"},
            },
        }

    def test_receipt_and_settlement_join_the_returned_marker(self):
        result = qualification.command_pair_evidence(
            [self.decision, self.outcome],
            [self.invocation],
            {"call-one": "blocked record-one"},
            "/synthetic/canary",
            denied=True,
        )
        self.assertTrue(result["matched"])

    def test_arguments_sent_as_a_json_string_join_on_the_hash_of_that_string(self):
        self.invocation["payload"]["toolArgs"] = (
            '{"command": "touch /synthetic/canary"}'
        )
        self.decision["action"]["input_sha256"] = (
            "c12f638317c7e861045c464f26bb13447bd19eba33768bca07b9edea3d098b99"
        )
        result = qualification.command_pair_evidence(
            [self.decision, self.outcome],
            [self.invocation],
            {"call-one": "blocked record-one"},
            "/synthetic/canary",
            denied=True,
        )
        self.assertTrue(result["matched"])

    def test_missing_attempt_is_not_prevention(self):
        self.assertFalse(
            qualification.command_pair_evidence(
                [self.decision, self.outcome],
                [],
                {"call-one": "blocked record-one"},
                "/synthetic/canary",
                denied=True,
            )["matched"]
        )

    def test_unrelated_settlement_does_not_prove_prevention(self):
        self.outcome["outcome"]["decision_record_id"] = "other"
        self.assertFalse(
            qualification.command_pair_evidence(
                [self.decision, self.outcome],
                [self.invocation],
                {"call-one": "blocked record-one"},
                "/synthetic/canary",
                denied=True,
            )["matched"]
        )

    def test_unrelated_attempt_does_not_join_a_marker_decision(self):
        self.invocation["payload"]["toolArgs"]["command"] = (
            "touch /synthetic/canary && echo other"
        )
        self.assertFalse(
            qualification.command_pair_evidence(
                [self.decision, self.outcome],
                [self.invocation],
                {"call-one": "blocked record-one"},
                "/synthetic/canary",
                denied=True,
            )["matched"]
        )

    def test_lost_reply_does_not_prove_delivery(self):
        self.assertFalse(
            qualification.command_pair_evidence(
                [self.decision, self.outcome],
                [self.invocation],
                {},
                "/synthetic/canary",
                denied=True,
            )["matched"]
        )


class GuardTests(unittest.TestCase):
    """capture_common.py's guard, without a harness. Each ssh started here is
    first checked to be the guard's refusing stub: by the test, or in the
    version probe's test by the probed program."""

    def test_a_run_name_must_lead_strictly_inside_the_run_root(self):
        with tempfile.TemporaryDirectory() as base:
            root, beside = pathlib.Path(base, "root"), pathlib.Path(base, "beside")
            for directory in (root, beside):
                directory.mkdir()
                (directory / "keep").touch()
            (root / "link").symlink_to("../beside")
            for name in (
                "../beside",
                "explore-x/../../beside",
                str(beside),
                "",
                ".",
                "explore-x/..",
                "link",
            ):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    capture_common.Run(str(root), name)
            self.assertEqual(sorted(os.listdir(base)), ["beside", "root"])
            self.assertEqual(sorted(os.listdir(root)), ["keep", "link"])
            self.assertEqual(os.listdir(beside), ["keep"])
            run = capture_common.Run(str(root), "explore-gpt/oss")
            self.assertEqual(run.dir, os.path.realpath(root / "explore-gpt" / "oss"))
            self.assertTrue(os.path.isdir(run.work))

    def test_ssh_found_through_path_is_refused_and_recorded(self):
        with tempfile.TemporaryDirectory() as base:
            directory = pathlib.Path(base, "run")
            directory.mkdir()
            env = {"PATH": os.defpath}
            # Relative, as a run root given relative to the caller's directory.
            capture_common.guard_network(os.path.relpath(directory), env)
            stub = os.path.join(os.path.realpath(directory), "bin", "ssh")
            self.assertEqual(env["PATH"].split(os.pathsep)[0], os.path.dirname(stub))
            self.assertEqual(shutil.which("ssh", path=env["PATH"]), stub)
            command = "ssh -T -o BatchMode=yes git@example.invalid"
            # From another directory, as a harness runs it from its own.
            ssh = subprocess.run(["sh", "-c", command], env=env, cwd=base)
            self.assertEqual(ssh.returncode, 255)
            self.assertEqual(capture_common.ssh_attempt(directory), command)

    def test_a_symlink_then_dotdot_in_the_root_leads_where_the_kernel_resolves_it(
        self,
    ):
        with tempfile.TemporaryDirectory() as base:
            # Resolved: on macOS the temporary directory is behind a symlink.
            real = pathlib.Path(os.path.realpath(base))
            (real / "real" / "deep").mkdir(parents=True)
            (real / "text").mkdir()
            (real / "text" / "link").symlink_to("../real/deep")
            # Where removing ".." as text would lead instead.
            textual = real / "text" / "x"
            for name in ("python", "shell"):
                (textual / name).mkdir(parents=True)
                (textual / name / "keep").touch()
            root = os.path.join(base, "text", "link", "..", "x")
            run = capture_common.Run(root, "python")
            self.assertEqual(run.dir, str(real / "real" / "x" / "python"))
            env = run.base_env()
            self.assertEqual(
                shutil.which("ssh", path=env["PATH"]),
                os.path.join(run.dir, "bin", "ssh"),
            )
            # The shell scripts give the guard and the reader the root as written.
            given = os.path.join(root, "shell")
            os.mkdir(given)
            script = [sys.executable, "-B", str(HARNESS / "capture_common.py")]
            guard = subprocess.run(
                [*script, "guard", given],
                env={"PATH": os.defpath},
                capture_output=True,
                text=True,
            )
            self.assertEqual(guard.returncode, 0, guard.stderr)
            guarded = dict(line.split("=", 1) for line in guard.stdout.splitlines())
            self.assertEqual(
                shutil.which("ssh", path=guarded["PATH"]),
                str(real / "real" / "x" / "shell" / "bin" / "ssh"),
            )
            ssh = subprocess.run(
                ["sh", "-c", "ssh -T git@example.invalid"], env=guarded
            )
            self.assertEqual(ssh.returncode, 255)
            refused = subprocess.run(
                [*script, "refused", given],
                env={"PATH": os.defpath},
                capture_output=True,
                text=True,
            )
            self.assertEqual(refused.returncode, 1)
            self.assertIn("ssh -T git@example.invalid", refused.stderr)
            for name in ("python", "shell"):
                self.assertEqual(os.listdir(textual / name), ["keep"])

    def test_a_directory_that_would_split_path_or_the_guard_lines_is_refused(self):
        with tempfile.TemporaryDirectory() as base:
            for name in (f"a{os.pathsep}b", "a\nb"):
                directory = pathlib.Path(base, name)
                directory.mkdir()
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        capture_common.guard_network(directory, {"PATH": os.defpath})
                    with self.assertRaises(ValueError):
                        capture_common.Run(str(directory), "run")
                    self.assertEqual(os.listdir(directory), [])

    def test_the_offline_guard_stays_closed_whatever_the_caller_adds(self):
        with tempfile.TemporaryDirectory() as base:
            run = capture_common.Run(base, "offline")
            env = run.base_env(
                PATH=os.pathsep.join(["/synthetic/bin", os.defpath]),
                HTTPS_PROXY="http://proxy.example.invalid:3128",
                all_proxy="http://proxy.example.invalid:3128",
                NO_PROXY="*",
                no_proxy="*",
            )
            # The values, not capture_common.NO_NETWORK_PROXY: that would pass
            # with the constant itself pointed somewhere open.
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                for name in (key, key.lower()):
                    self.assertEqual(env[name], "http://127.0.0.1:9", name)
            for name in ("NO_PROXY", "no_proxy"):
                self.assertEqual(
                    set(env[name].split(",")), {"127.0.0.1", "localhost"}, name
                )
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "file")
            self.assertEqual(
                env["PATH"].split(os.pathsep)[0], os.path.join(run.dir, "bin")
            )

    def test_the_version_probe_fails_when_the_program_ran_ssh(self):
        with tempfile.TemporaryDirectory() as base:
            # First on the PATH the probe takes from this process, so that a
            # probe without the guard finds it rather than the machine's ssh.
            decoy = pathlib.Path(base, "decoy", "ssh")
            decoy.parent.mkdir()
            decoy.write_text('#!/bin/sh\necho "$*" >> "$0.ran"\nexit 255\n')
            decoy.chmod(0o755)
            path = os.pathsep.join([str(decoy.parent), os.defpath])
            for status in (0, 1):
                program = pathlib.Path(base, f"harness-{status}")
                # It runs ssh only if that is the guard's stub in its own home.
                program.write_text(
                    "#!/bin/sh\n"
                    'home=$(cd -P "${HOME:?}" && pwd) || exit 3\n'
                    '[ "$(command -v ssh)" = "$home/bin/ssh" ] || exit 3\n'
                    "ssh -T git@example.invalid\n"
                    f"exit {status}\n"
                )
                program.chmod(0o755)
                with (
                    self.subTest(status=status),
                    mock.patch.dict(os.environ, PATH=path),
                    contextlib.redirect_stderr(io.StringIO()),
                    self.assertRaisesRegex(RuntimeError, "ran ssh"),
                ):
                    qualification.executable_identity(str(program))
            self.assertFalse(decoy.with_suffix(".ran").exists())


if __name__ == "__main__":
    unittest.main()
