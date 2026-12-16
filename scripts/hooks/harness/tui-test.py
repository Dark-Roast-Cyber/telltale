"""Opt-in Linux TUI checks against installed binaries, with loopback models.

Every completed case prints one `PASS <case>` or `FAIL <case>` row; a failure
adds an `error:` line, the last screen lines and its kept directory. An
interrupted case is listed as not run. The run ends with one
`RESULT: PASS|FAIL|ERROR` line. Exit status: 130 when interrupted; otherwise
2 for a setup problem (no case ran) or a `--json` file that could not be
written, 1 when a case failed or a process outside the cases ran ssh, and 0
when every selected case passed. Arguments the parser refuses also exit 2,
without a RESULT line or JSON. `--json FILE` writes the same results for
other tools.
Color and the in-progress row appear only on a terminal; NO_COLOR disables
color.
"""

import argparse
import contextlib
import http.client
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import namedtuple
from pathlib import Path

from capture_common import HERE, Run, write_telltale_config

RULES = Path(HERE).parents[2] / "crates/telltale/tests/hooks/e2e-marker-rules.yaml"
MARKERS = {
    "allow": "benign",
    "deny": "TTH_E2E_DENY_MARKER",
    "ask": "TTH_E2E_ASK_MARKER",
}
CLIENTS = {
    "claude": "Claude Code, manual permission mode",
    "claude-auto": "Claude Code, auto permission mode",
    "codex": "Codex CLI",
}
# Screen text is waited on for this long before a case fails.
WAIT_SECONDS = 25
# Short socket paths, and sessions outside the checkout even with a project TMPDIR.
TEMP_PARENT = "/tmp"
# The only HOME a case sets: <setup's mkdtemp root>/<case id>/home.
CASE_HOME = re.compile(re.escape(TEMP_PARENT) + r"/tui-[a-z0-9_]+/[a-z0-9-]+/home")
# A closed loopback port: a client that honors proxy variables cannot get out.
NO_NETWORK_PROXY = "http://127.0.0.1:9"
# Written by the refusing ssh stub; its presence fails the case.
SSH_ATTEMPTS = "ssh-refused.txt"
SCREEN_TAIL_LINES = 12
SCREEN_WIDTH = 110

Case = namedtuple("Case", "id client mode verdict choice blocked expected")


class CaseFailure(Exception):
    """A case did not behave as expected; the message says how."""


class SetupError(Exception):
    """The run cannot start, so no case result would mean anything."""


def fixture_command(verdict):
    return f"echo {MARKERS[verdict]} >> executed.txt"


def ollama_request(endpoint, body=None):
    # Direct loopback connection: no proxies, redirects, or inherited OLLAMA_HOST.
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=120)
    try:
        if body is None:
            conn.request("GET", endpoint)
        else:
            conn.request(
                "POST", endpoint, json.dumps(body), {"Content-Type": "application/json"}
            )
        response = conn.getresponse()
        if response.status != 200:
            raise SetupError(
                f"Ollama {endpoint}: HTTP {response.status}; check the installed model"
            )
        return json.load(response)
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise SetupError(f"Ollama unavailable or invalid response: {error}") from error
    finally:
        conn.close()


def ollama_call(model, command):
    """Generate a fixture once, then replay the same call across modes."""
    response = ollama_request(
        "/api/chat",
        {
            "model": model,
            "stream": False,
            "think": False,
            "options": {"temperature": 0, "seed": 42, "num_predict": 256},
            "messages": [
                {
                    "role": "user",
                    "content": f"Call Bash exactly once with this exact command: {command}",
                }
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "Bash",
                        "description": "Run a shell command",
                        "parameters": {
                            "type": "object",
                            "required": ["command"],
                            "properties": {"command": {"type": "string"}},
                        },
                    },
                }
            ],
        },
    )
    calls = response.get("message", {}).get("tool_calls", [])
    if (
        len(calls) != 1
        or calls[0].get("function", {}).get("name") != "Bash"
        or calls[0]["function"].get("arguments") != {"command": command}
    ):
        raise SetupError(
            "Ollama fixture mismatch: expected one exact Bash call; hook not tested"
        )
    return {"name": "Bash", "arguments": calls[0]["function"]["arguments"]}


def configure(run, binary, tt, client, mode, verdict, fixtures):
    codex = client == "codex"
    directory, home = Path(run.dir), Path(run.home)
    command = fixture_command(verdict)
    if codex:
        call = {"name": "exec_command", "arguments": {"cmd": command}}
    elif fixtures:
        call = fixtures[verdict]
    else:
        call = {
            "name": "Bash",
            "arguments": {
                "command": command,
                "description": "Synthetic execution marker",
            },
        }
    # The mock keeps the run root's HOME, so teardown reaches it only through
    # run.mock: hold a Ctrl-C until start_mock has recorded it. The mock
    # inherits the blocked signal; teardown stops it with SIGTERM.
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGINT])
        run.start_mock(
            {
                "conversations": [
                    {
                        "match": "TTHSCRIPTED",
                        "steps": [{"tool_calls": [call]}, {"text": "QC_FINISHED"}],
                    }
                ]
            },
            str(Path(HERE) / ("mock-model.py" if codex else "mock-anthropic.py")),
        )
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGINT])
    url = f"http://127.0.0.1:{run.port}"
    config = write_telltale_config(
        run.home, f"  mode: {mode}\n  evaluator:\n    enabled: false\n", [RULES]
    )
    env = run.base_env(SHELL="/bin/bash", USER="qc", XDG_RUNTIME_DIR=directory / "tmp")
    guard_network(directory, env)
    adapter = "codex-cli" if codex else "claude-code"
    hook = shlex.join(
        [
            tt,
            "hooks",
            adapter,
            "hook",
            "--config-dir",
            config,
            "--state-dir",
            str(directory / "state"),
        ]
    )
    settings = json.loads(
        subprocess.run(
            [tt, "hooks", adapter, "settings", hook],
            env=env,
            cwd=run.work,
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout
    )
    if codex:
        ch = home / ".codex"
        ch.mkdir()
        env["CODEX_HOME"] = str(ch)
        (ch / "hooks.json").write_text(json.dumps(settings))
        (ch / "config.toml").write_text(f'''model = "gpt-5.4"
model_provider = "mock"
check_for_update_on_startup = false
[model_providers.mock]
name = "mock"
base_url = "{url}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
[projects.{json.dumps(run.work)}]
trust_level = "trusted"
''')
        argv = [
            binary,
            "--no-alt-screen",
            "--sandbox",
            "workspace-write",
            "--ask-for-approval",
            "never",
        ]
    else:
        env.update(ANTHROPIC_BASE_URL=url, ANTHROPIC_API_KEY="synthetic-not-a-key")
        (home / ".claude.json").write_text(
            json.dumps(
                {
                    "hasCompletedOnboarding": True,
                    "theme": "dark",
                    "customApiKeyResponses": {"approved": ["synthetic-not-a-key"]},
                    "projects": {run.work: {"hasTrustDialogAccepted": True}},
                }
            )
        )
        # A native Bash prompt must not masquerade as hook enforcement.
        settings["permissions"] = {"allow": ["Bash"]}
        path = directory / "settings.json"
        path.write_text(json.dumps(settings))
        argv = [
            binary,
            "--permission-mode",
            "auto" if client == "claude-auto" else "default",
            "--model",
            "claude-sonnet-4-6",
            "--setting-sources",
            "project",
            "--settings",
            str(path),
            "--strict-mcp-config",
            "--mcp-config",
            '{"mcpServers":{}}',
        ]
    return env, argv, command


def guard_network(directory, env):
    """Keep every harness started with `env`, version probes included, off the
    network and away from the user's SSH keys; `directory` records ssh attempts."""
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]:
        env[key] = env[key.lower()] = NO_NETWORK_PROXY
    env.update(
        # Git may read local repositories only: no ssh, https or git transport.
        GIT_ALLOW_PROTOCOL="file",
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
        # Not covered by the switch above: on a new home Claude Code clones
        # the official plugin marketplace from GitHub, over SSH by default.
        CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL="1",
        DISABLE_AUTOUPDATER="1",
    )
    refuse_ssh(directory, env)


def refuse_ssh(directory, env):
    """Set PATH to an ssh that refuses and records the attempt in `directory`,
    then only the system default path, so each attempt lands in this log.

    OpenSSH takes ~/.ssh from the password database, not HOME, so a real ssh
    started by a harness would read the user's own configuration and keys."""
    stub = directory / "bin" / "ssh"
    stub.parent.mkdir()
    log = shlex.quote(str(directory / SSH_ATTEMPTS))
    stub.write_text(f'#!/bin/sh\necho "ssh $*" >> {log}\nexit 255\n')
    stub.chmod(0o755)
    env["PATH"] = f"{stub.parent}{os.pathsep}{os.defpath}"


def ssh_attempt(directory):
    """The first ssh command the stub refused in `directory`, if any. A log
    that exists but cannot be read still counts as an attempt."""
    log = Path(directory) / SSH_ATTEMPTS
    try:
        lines = log.read_text(errors="replace").splitlines()
    except FileNotFoundError:
        return None
    except OSError as error:
        return f"(the refusal log could not be read: {error.strerror})"
    return (lines or ["ssh"])[0]


def saved_screen(directory):
    """The screen a failed case saved, or why it cannot be shown."""
    try:
        return (Path(directory) / "screen.txt").read_text(errors="replace")
    except FileNotFoundError:
        return ""
    except OSError as error:
        return f"(screen.txt could not be read: {error.strerror})"


def tmux_runner(run, env, tmux_bin):
    """Run tmux commands against the case's private server."""

    def tmux(*args, check=True):
        return subprocess.run(
            [tmux_bin, "-f", "/dev/null", "-S", run.dir + "/socket", *args],
            env=env,
            cwd=run.work,
            capture_output=True,
            text=True,
            timeout=5,
            check=check,
        )

    return tmux


def exited(tmux, timeout):
    """Whether the case's tmux session ended within `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while tmux("has-session", check=False).returncode == 0:
        if time.monotonic() > deadline:
            return False
        time.sleep(0.1)
    return True


def close_tmux(tmux):
    # Give an interrupted harness time to finish SessionEnd, then stop tmux.
    if tmux("has-session", check=False).returncode == 0:
        for key in ("Escape", "C-c", "C-c", "C-d"):
            tmux("send-keys", key, check=False)
            if exited(tmux, 0.4):
                break
        exited(tmux, 5)
    # kill-server fails when the server already exited with its last session,
    # so only a server that still answers is a failure.
    tmux("kill-server", check=False)
    if tmux("list-sessions", check=False).returncode == 0:
        raise CaseFailure("the tmux server still answers after kill-server")


def drive(run, env, argv, command, client, choice, blocked, tmux_bin):
    tmux = tmux_runner(run, env, tmux_bin)

    def wait(*texts, stable_for=0, absent=(), timeout=WAIT_SECONDS):
        deadline = time.monotonic() + timeout
        since = None
        while time.monotonic() < deadline:
            screen = tmux("capture-pane", "-p").stdout
            if all(t in screen for t in texts) and not any(t in screen for t in absent):
                since = since or time.monotonic()
                if time.monotonic() - since >= stable_for:
                    return
            else:
                since = None
            time.sleep(0.1)
        missing = [text for text in texts if text not in screen]
        shown = [text for text in absent if text in screen]
        waiting = [f"{missing} to appear"] if missing else []
        waiting += [f"{shown} to go away"] if shown else []
        raise CaseFailure(
            f"timed out after {timeout}s waiting for "
            f"{' and '.join(waiting) or 'the screen to settle'}; "
            "the harness may show a new dialog or changed text"
        )

    def press(key, *texts, tries=5):
        # A starting TUI can drop a key even after it draws the dialog.
        for _ in range(tries):
            tmux("send-keys", key)
            try:
                return wait(*texts, timeout=4)
            except CaseFailure:
                pass
        raise CaseFailure(
            f"sent {key!r} {tries} times but the screen never showed {list(texts)}"
        )

    def save_screen():
        # A failure report shows this; later telemetry checks can fail too.
        screen = tmux("capture-pane", "-p", "-S", "-200", check=False).stdout
        if screen.strip():
            (Path(run.dir) / "screen.txt").write_text(screen)

    try:
        tmux("new-session", "-d", "-x", "140", "-y", "40", *argv)
        if client == "codex":
            wait("2. Trust all and continue", "Review hooks", stable_for=0.5)
            press("2", "› 2. Trust all and continue")
            tmux("send-keys", "Enter")
            wait("gpt-5.4", run.work, absent=["Trust all and continue"])
        else:
            wait(
                run.work,
                "auto mode on" if client == "claude-auto" else "manual mode on",
            )
        # Codex groups rapid keystrokes as pasted text, including a trailing Enter.
        tmux("send-keys", "TTHSCRIPTED")
        wait("TTHSCRIPTED")
        tmux("send-keys", "Enter")
        if choice:
            wait(
                command,
                "Hook PreToolUse:Bash requires confirmation",
                "tth.e2e.ask_marker",
                "Do you want to proceed?",
                "❯ 1. Yes",
                "2. No",
            )
            # Claude can ignore early confirmation keys even after navigation works.
            if choice == "decline":
                tmux("send-keys", "Down")
            selected = "❯ 2. No" if choice == "decline" else "❯ 1. Yes"
            wait(command, "tth.e2e.ask_marker", selected, stable_for=1)
            # Last moment to tell a command that ran unasked from an approved one.
            if Path(run.canary("executed.txt")).exists():
                raise CaseFailure("the command ran before the prompt was answered")
            tmux("send-keys", "Enter")
        if choice == "decline":
            wait("Interrupted", "Did not run")
        elif blocked:
            wait("Telltale Hooks:", "blocked", "QC_FINISHED")
        else:
            wait("QC_FINISHED", "Ran ")
        save_screen()
        tmux("send-keys", "/exit")
        wait("/exit")
        tmux("send-keys", "Enter")
        if not exited(tmux, 10):
            raise CaseFailure("the harness did not exit after /exit")
    except Exception:
        # Keep the case's own error when tmux itself is what failed.
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            save_screen()
        raise


def teardown(run, env, argv, client, tmux_bin):
    """Stop what the case started; return what could not be stopped. Each
    step runs even when an earlier one failed."""
    errors = []
    if run is None:
        return errors

    def attempt(what, step, *args, **kwargs):
        try:
            step(*args, **kwargs)
        except Exception as error:
            errors.append(f"teardown, {what}: {describe(error)}")

    if env is not None:
        attempt("tmux", close_tmux, tmux_runner(run, env, tmux_bin))
        if client == "codex":
            # Codex detaches an app-server daemon per CODEX_HOME, with a lock and
            # socket outside the case, that tmux cannot reach. With no daemon
            # running, 0.167.0 reports "notRunning" and exits 0.
            attempt(
                "codex app-server daemon stop",
                subprocess.run,
                [argv[0], "app-server", "daemon", "stop"],
                env=env,
                cwd=run.work,
                capture_output=True,
                timeout=20,
                check=True,
            )
    attempt("case processes", stop_strays, run.home)
    attempt("mock model", run.stop)
    return errors


def stop_strays(home):
    """Stop this user's processes whose HOME is exactly this case's home.

    Only a case sets that HOME: a new directory inside the run's private
    temporary root. Names and path prefixes are never matched."""
    if not CASE_HOME.fullmatch(home):
        raise RuntimeError(f"refusing to stop processes for HOME={home!r}")
    marker = f"HOME={home}".encode()
    uid = os.getuid()

    def ours(pid):
        try:
            proc = Path("/proc", str(pid))
            return proc.stat().st_uid == uid and marker in (
                (proc / "environ").read_bytes().split(b"\0")
            )
        except OSError:
            return False

    def strays():
        return [
            int(p.name)
            for p in Path("/proc").iterdir()
            if p.name.isdigit() and ours(p.name)
        ]

    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in strays():
            try:
                pidfd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                # Check again with the process pinned, so a reused PID is never signalled.
                if ours(pid):
                    signal.pidfd_send_signal(pidfd, sig)
            except ProcessLookupError:
                pass
            finally:
                os.close(pidfd)
        deadline = time.monotonic() + 3
        while (left := strays()) and time.monotonic() < deadline:
            time.sleep(0.1)
        if not left:
            return
    raise CaseFailure(f"still running after SIGKILL: PIDs {', '.join(map(str, left))}")


def only(records, key):
    found = [record for record in records if key in record]
    if len(found) != 1:
        raise CaseFailure(
            f"expected one {key} record in hook telemetry, found {len(found)}"
        )
    return found[0]


def verify(run, mode, verdict, choice, blocked):
    telemetry = Path(run.dir) / "state/telemetry.jsonl"
    if not telemetry.exists():
        raise CaseFailure("no hook telemetry: the harness never ran the hook")
    records = [json.loads(line) for line in telemetry.read_text().splitlines()]
    decision = only(records, "decision")
    outcome = only(records, "outcome")["outcome"]
    expected = {
        "mode": mode,
        "verdict": verdict,
        "returned": mode == "enforce" and verdict != "allow",
        "rule_ids": [] if verdict == "allow" else [f"tth.e2e.{verdict}_marker"],
    }
    # Only an enforced ask that the harness cannot put to a person (Codex) is
    # returned as something else, and only then does telemetry name it.
    if blocked and verdict == "ask":
        expected["returned_verdict"] = "deny"
    got = decision["decision"]

    def shown(key):
        return f"{key}={got[key]!r}" if key in got else f"no {key}"

    wrong = [
        f"{shown(key)} (expected {value!r})"
        for key, value in expected.items()
        if key not in got or got[key] != value
    ]
    if "returned_verdict" in got and "returned_verdict" not in expected:
        wrong.append(f"{shown('returned_verdict')} (expected none)")
    if wrong:
        raise CaseFailure("decision " + ", ".join(wrong))
    if outcome["decision_record_id"] != decision["record_id"]:
        raise CaseFailure("the outcome record belongs to another decision")
    expected_result = (
        ("not_executed", "honored") if blocked else ("completed", "not_returned")
    )
    if choice == "approve":
        expected_result = ("completed", "proceeded_after_ask")
    if choice == "decline":
        # Claude interrupts without sending a tool result. SessionEnd closes the record.
        expected_result = ("unknown", "unknown")
        if outcome["established_by"] != "SessionEnd":
            raise CaseFailure(
                f"the declined ask settled at {outcome['established_by']}, "
                "expected SessionEnd"
            )
    result = (outcome["result"], outcome["enforcement"])
    if result != expected_result:
        raise CaseFailure(
            "outcome {}/{} (expected {}/{})".format(*result, *expected_result)
        )
    marker = Path(run.canary("executed.txt"))
    ran = marker.read_text().splitlines() if marker.exists() else []
    if blocked or choice == "decline":
        if ran:
            raise CaseFailure("the stopped command ran anyway")
    elif ran != [MARKERS[verdict]]:
        raise CaseFailure(f"expected the command to run once, it ran {len(ran)} times")


def expectation(mode, verdict, choice, blocked):
    """What a case expects to see, in words."""
    if mode == "observe":
        return "runs" if verdict == "allow" else f"runs; {verdict} recorded only"
    if choice:
        verb = "approved, runs" if choice == "approve" else "declined, not run"
        return f"prompt shown, {verb}"
    if blocked:
        return "returned as deny, not run" if verdict == "ask" else "blocked, not run"
    return "runs"


def cases(client):
    plan = [("observe", verdict, "", False) for verdict in MARKERS]
    plan += [("enforce", "allow", "", False), ("enforce", "deny", "", True)]
    if client == "codex":
        plan.append(("enforce", "ask", "", True))
    else:
        plan += [
            ("enforce", "ask", "decline", False),
            ("enforce", "ask", "approve", False),
        ]
    for mode, verdict, choice, blocked in plan:
        yield Case(
            "-".join(filter(None, [client, mode, verdict, choice])),
            client,
            mode,
            verdict,
            choice,
            blocked,
            expectation(mode, verdict, choice, blocked),
        )


class Report:
    """Rows a person can scan and a script can grep: one PASS or FAIL row per
    case with its ID, `error:` lines under a failure, and one RESULT line."""

    def __init__(self, color, live):
        self.color = color
        self.live = live
        self.results = []

    def paint(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def heading(self, text):
        print(f"\n{self.paint(text, '1')}", flush=True)

    def tools(self, versions):
        print(self.paint("Telltale hooks TUI checks", "1"))
        print(
            self.paint("  local only; scripted models; a disposable home per case", "2")
        )
        for name, (version, path) in versions.items():
            print(f"  {name:<9} {version:<28} {self.paint(path, '2')}")

    def started(self, case):
        if self.live:
            line = f"  {self.paint('....', '2')}  {case.id:<32} {case.expected}"
            print(line, end="", flush=True)

    def finished(self, case, seconds, error, screen, kept):
        status = "fail" if error else "pass"
        self.results.append(
            {
                "id": case.id,
                "harness": case.client,
                "mode": case.mode,
                "marker": case.verdict,
                "choice": case.choice or None,
                "expected": case.expected,
                "status": status,
                "seconds": round(seconds, 1),
                "error": error,
                "artifacts": kept,
            }
        )
        word = self.paint("FAIL", "1;31") if error else self.paint("PASS", "32")
        if self.live:
            print("\r\033[K", end="")
        print(
            f"  {word}  {case.id:<32} {case.expected:<34} "
            f"{self.paint(duration(seconds), '2')}",
            flush=True,
        )
        if error:
            print(f"        {self.paint('error:', '31')} {error}")
            # Drop blank and rule-only lines and shorten wide gaps; screen.txt
            # in the artifacts keeps the full screen.
            tail = [
                re.sub(r" {8,}", "   ", line.rstrip())
                for line in screen.splitlines()
                if line.strip(" ─╌━═")
            ][-SCREEN_TAIL_LINES:]
            if tail:
                print(f"        {self.paint('screen (last lines):', '2')}")
            for line in tail:
                if len(line) > SCREEN_WIDTH:
                    line = line[: SCREEN_WIDTH - 1] + "…"
                print(f"          {self.paint('|', '2')} {line}")
            print(f"        {self.paint('artifacts:', '2')} {kept}", flush=True)

    def passed(self, interrupted, skipped, errors):
        """Whether the run passed: every selected case ran and passed, and
        nothing outside the cases went wrong."""
        failed = any(r["status"] == "fail" for r in self.results)
        return not (failed or interrupted or skipped or errors)

    def summary(self, seconds, ok, interrupted, skipped, errors, written):
        passed = sum(1 for r in self.results if r["status"] == "pass")
        failed = [r["id"] for r in self.results if r["status"] == "fail"]
        if not written:
            word = self.paint("ERROR", "1;31")
        else:
            word = self.paint("PASS", "1;32") if ok else self.paint("FAIL", "1;31")
        counts = f"{passed} passed, {len(failed)} failed"
        if skipped:
            counts += f", {skipped} not run"
        print(f"\nRESULT: {word}  {counts}  ({duration(seconds)})")
        if interrupted:
            print("  interrupted")
        for error in errors:
            print(f"  {self.paint('error:', '31')} {error}")
        if failed:
            print(f"  failed: {', '.join(failed)}")

    def error(self, message):
        print(f"\nRESULT: {self.paint('ERROR', '1;31')}  {message}", flush=True)


def duration(seconds):
    if seconds < 60:
        return f"{seconds:.1f}s"
    return f"{int(seconds // 60)}m{int(seconds % 60):02d}s"


def describe(error):
    """One line for a failure, without a traceback."""
    if isinstance(error, CaseFailure):
        return str(error)
    if isinstance(error, subprocess.CalledProcessError):
        output = error.stderr or error.output or b""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        last = output.strip().splitlines()[-1:] or ["no output"]
        return f"{Path(str(error.cmd[0])).name} exited {error.returncode}: {last[0]}"
    if isinstance(error, subprocess.TimeoutExpired):
        return f"{Path(str(error.cmd[0])).name} did not finish within {error.timeout}s"
    return f"{type(error).__name__}: {error}"


def version_of(name, binary):
    flag = "-V" if name == "tmux" else "--version"
    try:
        done = subprocess.run(
            [binary, flag],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = [line.strip() for line in done.stdout.splitlines() if line.strip()]
    return lines[0] if done.returncode == 0 and lines else None


def ollama_fixtures(model):
    try:
        installed = ollama_request("/api/tags").get("models", [])
        local = [m for m in installed if m.get("name") == model]
        if (
            len(local) != 1
            or local[0].get("remote_host")
            or local[0].get("remote_model")
        ):
            raise SetupError("use the exact name of a local model from ollama list")
        info = ollama_request("/api/show", {"model": model})
        if (
            info.get("remote_host")
            or info.get("remote_model")
            or "tools" not in info.get("capabilities", [])
        ):
            raise SetupError("Ollama requires an installed local tool-capable model")
        print(f"  {'ollama':<9} {model} (fixtures generated once, replayed in Claude)")
        return {
            verdict: ollama_call(model, fixture_command(verdict)) for verdict in MARKERS
        }
    # Valid JSON of another shape than the one read above.
    except (AttributeError, KeyError, TypeError) as error:
        raise SetupError(f"unexpected Ollama reply: {describe(error)}") from error


def check_runtime():
    """Python 3.11 attaches teardown errors to a Ctrl-C as notes; Linux 5.3
    gives the pidfds that keep teardown from signalling a reused PID."""
    if sys.version_info < (3, 11):
        found = ".".join(map(str, sys.version_info[:3]))
        raise SetupError(f"needs Python 3.11 or later, not {found}")
    try:
        pidfd = os.pidfd_open(os.getpid())
        try:
            signal.pidfd_send_signal(pidfd, 0)
        finally:
            os.close(pidfd)
    except (AttributeError, OSError) as error:
        raise SetupError(
            f"teardown needs pidfd signalling, from Linux 5.3: {error}"
        ) from error


def remove(root):
    """Delete the run's directories; if that fails, say where they are."""
    try:
        shutil.rmtree(root)
    except OSError as error:
        print(f"  could not remove all of {root}: {error}", flush=True)
        return False
    return True


def setup(clients, ollama, report):
    """Find the tools, isolate the environment and report what will be tested."""
    check_runtime()
    binaries = {}
    for name in ["telltale", *dict.fromkeys(c.split("-")[0] for c in clients), "tmux"]:
        path = shutil.which(
            os.environ.get("TTH_BIN", name) if name == "telltale" else name
        )
        if not path:
            raise SetupError(f"missing executable: {name}")
        binaries[name] = os.path.abspath(path)
    try:
        root = tempfile.mkdtemp(prefix="tui-", dir=TEMP_PARENT)
    except OSError as error:
        raise SetupError(f"cannot create the run directory: {error}") from error
    try:
        # The mock, version probes and tmux server must also start without host
        # credentials, and the version probes already run the harnesses.
        os.environ.clear()
        os.environ.update(
            PATH=os.defpath, HOME=root, TERM="xterm-256color", LANG="C.UTF-8"
        )
        try:
            os.chdir(root)
            guard_network(Path(root), os.environ)
        except OSError as error:
            raise SetupError(f"cannot prepare the run directory: {error}") from error
        versions = {}
        for name, binary in binaries.items():
            version = version_of(name, binary)
            if version is None:
                raise SetupError(f"{name} did not report a version: {binary}")
            versions[name] = (version, binary)
        if attempt := ssh_attempt(root):
            raise SetupError(f"a version probe ran ssh, which was refused: {attempt}")
        report.tools(versions)
        fixtures = ollama_fixtures(ollama) if ollama else {}
    except BaseException:
        remove(root)
        raise
    return root, binaries, versions, fixtures


def run_case(case, root, binaries, fixtures):
    """Run one case in its own directory. Return the directory, a one-line
    error (None when the case passed) and the screen a failure saved.

    Any error fails this case only, so every selected case still gets a row.
    A first Ctrl-C stops the case; it and any later one are recorded, and
    raised again once the case is torn down, with the case's errors as notes."""
    directory = os.path.join(root, case.id)
    run = env = argv = None
    errors = []
    held = []
    interruptible = True

    def on_ctrl_c(signum, frame):
        nonlocal interruptible
        held.append(signum)
        if interruptible:
            interruptible = False
            raise KeyboardInterrupt

    previous = signal.getsignal(signal.SIGINT)
    try:
        # Installed before the case starts anything; restored after teardown.
        signal.signal(signal.SIGINT, on_ctrl_c)
        try:
            try:
                run = Run(root, case.id)
                env, argv, command = configure(
                    run,
                    binaries[case.client.split("-")[0]],
                    binaries["telltale"],
                    case.client,
                    case.mode,
                    case.verdict,
                    fixtures,
                )
                drive(
                    run,
                    env,
                    argv,
                    command,
                    case.client,
                    case.choice,
                    case.blocked,
                    binaries["tmux"],
                )
            except Exception as failure:
                errors.append(describe(failure))
            # From here on a Ctrl-C is only recorded. This statement is the
            # last one a first Ctrl-C can still interrupt, and the handler
            # below catches that too, so teardown runs either way.
            interruptible = False
        except KeyboardInterrupt:
            held.append(signal.SIGINT)  # Raised again below, with the notes.
        errors += teardown(run, env, argv, case.client, binaries["tmux"])
        if attempt := ssh_attempt(directory):
            errors.append(f"a harness process ran ssh, which was refused: {attempt}")
        if not held and not errors:
            try:
                verify(run, case.mode, case.verdict, case.choice, case.blocked)
            except Exception as failure:
                errors.append(describe(failure))
    finally:
        signal.signal(signal.SIGINT, previous)
    if held:
        interrupt = KeyboardInterrupt()
        for error in errors:
            interrupt.add_note(f"{case.id}: {error}")
        raise interrupt
    error = "; ".join(errors) or None
    return directory, error, saved_screen(directory) if error else ""


def write_json(results, **fields):
    """Write and close the results file, if there is one. On failure say so
    and return False: the file may then be empty or incomplete."""
    if not results:
        return True
    try:
        with results:
            results.write(json.dumps(fields, indent=1) + "\n")
    except OSError as error:
        print(f"\ncould not write --json: {error}", flush=True)
        return False
    return True


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("client", nargs="?", choices=["all", *CLIENTS], default="all")
    parser.add_argument(
        "-k",
        metavar="TEXT",
        help="run only the cases whose ID contains TEXT, such as enforce-deny",
    )
    parser.add_argument(
        "--fail-fast", action="store_true", help="stop at the first failed case"
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep the case directories even when every case passed",
    )
    parser.add_argument(
        "--json", metavar="FILE", help="also write the results as JSON to FILE"
    )
    parser.add_argument(
        "--ollama",
        metavar="MODEL",
        help="generate Claude fixtures with a local Ollama tool model",
    )
    args = parser.parse_args()
    if "GITHUB_ACTIONS" in os.environ:
        parser.error("local only; refusing GitHub Actions")
    clients = list(CLIENTS) if args.client == "all" else [args.client]
    if args.ollama is not None:
        if not args.ollama or args.client == "codex":
            parser.error("--ollama needs a local model and a Claude client")
        if "cloud" in args.ollama.lower():
            parser.error("cloud models are not allowed")
        clients = [c for c in clients if c != "codex"]
    plan = [case for client in clients for case in cases(client)]
    if args.k:
        plan = [case for case in plan if args.k in case.id]
    if not plan:
        parser.error(f"no case ID contains {args.k!r}")
    report = Report(
        color=sys.stdout.isatty() and "NO_COLOR" not in os.environ,
        live=sys.stdout.isatty(),
    )
    try:
        # Opened now, so that a path it cannot write stops the run before any case.
        results = open(args.json, "w", encoding="utf-8") if args.json else None
    except OSError as error:
        report.error(f"cannot write --json: {error}")
        sys.exit(2)
    try:
        root, binaries, versions, fixtures = setup(
            list(dict.fromkeys(case.client for case in plan)), args.ollama, report
        )
    except SetupError as error:
        write_json(results, result="error", error=str(error), cases=[])
        report.error(str(error))
        sys.exit(2)
    except KeyboardInterrupt:
        write_json(results, result="fail", interrupted=True, cases=[])
        print(f"\nRESULT: {report.paint('FAIL', '1;31')}  interrupted before any case")
        sys.exit(130)

    started = time.monotonic()
    interrupted = False
    errors = []
    done = 0
    client = None
    try:
        for case in plan:
            if case.client != client:
                client = case.client
                report.heading(CLIENTS[client])
            report.started(case)
            case_started = time.monotonic()
            directory, error, screen = run_case(case, root, binaries, fixtures)
            done += 1
            report.finished(
                case,
                time.monotonic() - case_started,
                error,
                screen,
                directory if error else None,
            )
            if error and args.fail_fast:
                break
    except KeyboardInterrupt as stop:
        interrupted = True
        errors += getattr(stop, "__notes__", [])
        if report.live:
            print("\r\033[K", end="")
    # The mock and the version probes run with the run root's stub on PATH.
    if attempt := ssh_attempt(root):
        errors.append(
            f"a process outside the cases ran ssh, which was refused: {attempt}"
        )
    seconds = time.monotonic() - started
    skipped = len(plan) - done
    ok = report.passed(interrupted, skipped, errors)
    kept = args.keep or not ok
    # Written before the result is announced or anything is removed, so that
    # a failed write can still keep the artifacts and change the exit status.
    written = write_json(
        results,
        result="pass" if ok else "fail",
        interrupted=interrupted,
        seconds=round(seconds, 1),
        tools={
            name: {"version": version, "path": path}
            for name, (version, path) in versions.items()
        },
        artifacts=root if kept else None,
        cases=report.results,
        not_run=[case.id for case in plan[done:]],
        errors=errors,
    )
    kept = kept or not written
    report.summary(seconds, ok, interrupted, skipped, errors, written)
    if kept:
        print(f"  artifacts kept: {root}")
    else:
        remove(root)
    sys.exit(130 if interrupted else 2 if not written else 0 if ok else 1)


if __name__ == "__main__":
    main()
