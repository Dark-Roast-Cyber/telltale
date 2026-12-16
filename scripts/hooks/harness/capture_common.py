"""Shared helpers for harness contract captures (capture tooling, not the product).

Each scenario gets a disposable run directory with its own HOME, harness config
home and working directory, a scripted mock model (mock-model.py) on a loopback
port, and a stub hook that records every payload. The canary file is ground
truth: it exists only if the harness executed the canary command.

Every harness gets its environment through `guard_network`. The shell scripts,
which do not use `Run`, take it from the command line:

    capture_common.py guard DIR       print NAME=VALUE lines to add to the environment,
                                      or exit 1 if DIR cannot be guarded
    capture_common.py refused DIR...  exit 1, naming each DIR in which ssh was refused
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
STUB = os.path.join(HERE, "stubs", "stub-hook.py")
MOCK = os.path.join(HERE, "mock-model.py")
# A closed loopback port: a client that honors proxy variables cannot get out.
NO_NETWORK_PROXY = "http://127.0.0.1:9"
# Written by the refusing ssh stub; its presence fails the run.
SSH_ATTEMPTS = "ssh-refused.txt"
PASS_ENV = (
    "PATH",
    "LANG",
    "TERM",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
)


def write_telltale_config(home, hooks, rules=(), text=None):
    """Telltale's user config root under `home`, which base_env makes XDG_CONFIG_HOME's
    parent: `hooks` is the body of the `hooks:` settings section (indented YAML lines),
    `rules` are rule files copied into rules.d, and `text`, if given, replaces the whole
    settings file. The hook reads this root the way an installed one reads the default."""
    root = os.path.join(home, ".config", "telltale")
    os.makedirs(os.path.join(root, "settings.d"), exist_ok=True)
    with open(os.path.join(root, "settings.d", "hooks.yaml"), "w") as f:
        f.write(text if text is not None else f"version: 1\nhooks:\n{hooks}")
    if rules:
        os.makedirs(os.path.join(root, "rules.d"), exist_ok=True)
        for path in rules:
            shutil.copy2(path, os.path.join(root, "rules.d", os.path.basename(path)))
    return root


def guard_network(directory, env, offline=True):
    """Keep every harness started with `env`, version probes included, away
    from the user's SSH keys and Git remotes, and with `offline` off the
    network; `directory` records ssh attempts. A harness that talks to a real
    provider needs `offline=False`."""
    if offline:
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]:
            env[key] = env[key.lower()] = NO_NETWORK_PROXY
        # Loopback only: a host exempted from proxies would bypass the closed one.
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    env.update(
        # Git may read local repositories only: no ssh, https or git transport.
        GIT_ALLOW_PROTOCOL="file",
        # Not covered by CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: on a new home
        # Claude Code clones the official plugin marketplace from GitHub, over
        # SSH by default.
        CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL="1",
        DISABLE_AUTOUPDATER="1",
    )
    refuse_ssh(directory, env)


def guarded_directory(directory):
    """`directory` made absolute, because a harness looks PATH up from its own
    working directory. Raises ValueError, before anything is written, for a
    path that cannot hold the refusing ssh: there is no safe way to escape it."""
    directory = os.path.abspath(directory)
    for part, why in (
        (os.pathsep, "the PATH separator, which would split the stub's PATH entry"),
        ("\n", "a line break, which would split the guard command's lines"),
    ):
        if part in directory:
            raise ValueError(f"cannot guard {directory!r}: its path contains {why}")
    return directory


def refuse_ssh(directory, env):
    """Put an ssh that refuses and records the attempt in `directory` first
    on PATH, so each attempt found through PATH lands in this log.

    OpenSSH takes ~/.ssh from the password database, not HOME, so a real ssh
    started by a harness would read the user's own configuration and keys."""
    directory = Path(guarded_directory(directory))
    stub = directory / "bin" / "ssh"
    stub.parent.mkdir(exist_ok=True)
    log = shlex.quote(str(directory / SSH_ATTEMPTS))
    stub.write_text(f'#!/bin/sh\necho "ssh $*" >> {log}\nexit 255\n')
    stub.chmod(0o755)
    # A stub that cannot be executed, as on a noexec mount, is skipped for the
    # next ssh on PATH without a word. On Linux access() also checks the mount.
    if not os.access(stub, os.X_OK):
        raise ValueError(
            f"cannot guard {str(directory)!r}: the refusing ssh cannot be executed "
            "there, so a harness would run the next ssh on PATH"
        )
    env["PATH"] = f"{stub.parent}{os.pathsep}{env.get('PATH', os.defpath)}"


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


def report_ssh_attempt(directory):
    """`ssh_attempt`, also reported on stderr. The stub refused it, but a run
    in which a process tried ssh must still fail: the guard is not proof that
    nothing else got out."""
    attempt = ssh_attempt(directory)
    if attempt:
        print(
            f"{directory}: a harness process ran ssh, which was refused: {attempt}",
            file=sys.stderr,
            flush=True,
        )
    return attempt


class Run:
    def __init__(self, root, name):
        self.name = name
        # Checked before anything is created or started, the mock model included.
        # The directory is removed below, and abspath resolves ".." in a name as
        # text, so it must stay strictly inside the root, symlinks resolved.
        root = os.path.abspath(root)
        directory = os.path.abspath(os.path.join(root, name))
        real_root, real_dir = os.path.realpath(root), os.path.realpath(directory)
        if real_dir == real_root:
            raise ValueError(f"run name {name!r} names the run root {root!r} itself")
        if os.path.commonpath([real_root, real_dir]) != real_root:
            raise ValueError(
                f"run name {name!r} leads outside {root!r}, to {real_dir!r}"
            )
        self.dir = guarded_directory(directory)
        shutil.rmtree(self.dir, ignore_errors=True)
        self.home = os.path.join(self.dir, "home")
        self.work = os.path.join(self.dir, "work")
        for d in (self.home, self.work):
            os.makedirs(d)
        # The stub now, so that a directory that cannot hold it is refused
        # before the mock model starts; base_env writes it again.
        refuse_ssh(self.dir, {})
        self.rec_log = os.path.join(self.dir, "hooks.jsonl")
        self.model_log = os.path.join(self.dir, "model-requests.jsonl")
        open(self.rec_log, "w").close()
        self.mock = None
        self.port = None

    def canary(self, name="canary.txt"):
        return os.path.join(self.work, name)

    def start_mock(self, script, server=MOCK):
        path = os.path.join(self.dir, "mock-script.json")
        with open(path, "w") as f:
            json.dump(script, f, indent=1)
        port_file = os.path.join(self.dir, "mock.port")
        self.mock = subprocess.Popen(
            [sys.executable, "-I", "-B", server, path, self.model_log, port_file]
        )
        for _ in range(100):
            if os.path.exists(port_file) and open(port_file).read().strip():
                self.port = int(open(port_file).read())
                return self.port
            time.sleep(0.05)
        raise RuntimeError("mock model did not start")

    def stop(self):
        """Stop the mock model: SIGTERM, then SIGKILL if it is still running
        after 5 seconds. Either way it is reaped before this returns."""
        if self.mock:
            self.mock.terminate()
            try:
                self.mock.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.mock.kill()
                self.mock.wait()

    def base_env(self, offline=True, **extra):
        """The harness's environment, guarded by `guard_network` after `extra`
        is applied. `offline=False` is for a harness that talks to a real
        provider; with a scripted model on loopback, keep the default."""
        env = {k: os.environ[k] for k in PASS_ENV if k in os.environ}
        no_proxy = ",".join(
            filter(None, [os.environ.get("NO_PROXY", ""), "127.0.0.1", "localhost"])
        )
        env.update(
            HOME=self.home,
            TMPDIR=os.path.join(self.dir, "tmp"),
            NO_PROXY=no_proxy,
            no_proxy=no_proxy,
            REC_LOG=self.rec_log,
            XDG_CONFIG_HOME=os.path.join(self.home, ".config"),
            XDG_DATA_HOME=os.path.join(self.home, ".local", "share"),
            XDG_STATE_HOME=os.path.join(self.home, ".local", "state"),
            XDG_CACHE_HOME=os.path.join(self.home, ".cache"),
        )
        os.makedirs(env["TMPDIR"], exist_ok=True)
        env.update({k: str(v) for k, v in extra.items()})
        guard_network(self.dir, env, offline)
        return env

    def run(self, argv, env, timeout=180, stdin=subprocess.DEVNULL):
        t0 = time.time()
        with (
            open(os.path.join(self.dir, "stdout.txt"), "w") as out,
            open(os.path.join(self.dir, "stderr.txt"), "w") as err,
        ):
            try:
                p = subprocess.run(
                    argv,
                    cwd=self.work,
                    env=env,
                    stdout=out,
                    stderr=err,
                    timeout=timeout,
                    stdin=stdin,
                )
                code = p.returncode
            except subprocess.TimeoutExpired:
                code = "timeout"
        self.elapsed = round(time.time() - t0, 1)
        self.exit = code
        return code

    def records(self):
        return [json.loads(l) for l in open(self.rec_log) if l.strip()]

    def model_requests(self):
        if not os.path.exists(self.model_log):
            return []
        return [json.loads(l) for l in open(self.model_log) if l.strip()]

    def summary(self, canary_name="canary.txt", expect=None, note=""):
        present = os.path.exists(self.canary(canary_name))
        recs = self.records()
        events = [r["label"] + ("*" if r["mode"] != "noop" else "") for r in recs]
        verdict = ""
        if expect:
            verdict = "PASS" if (present == (expect == "present")) else "FAIL"
        ssh = report_ssh_attempt(self.dir)
        if ssh:
            verdict = "FAIL"
        line = {
            "scenario": self.name,
            "canary": "present" if present else "absent",
            "expect": expect,
            "verdict": verdict,
            "exit": self.exit,
            "secs": self.elapsed,
            "events": events,
            "note": note,
            "ssh_refused": ssh,
        }
        with open(os.path.join(self.dir, "summary.json"), "w") as f:
            json.dump(line, f, indent=1)
        print(json.dumps(line))
        return line


HOOK_VERDICTS = ("deny", "ask", "allow", "silent")


def hook_verdict_ok(decisions, hook):
    """Whether the recorded decisions show what a scenario expects of the hook.

    The canary cannot show that alone: the harness can stop a call too, and a
    call that was never attempted leaves no canary either. `deny` and `ask`
    need a decision with that verdict that the hook returned. `allow` needs a
    decision, and every decision to be allow. `silent` needs no decision: the
    hook did not run, or it answered without evaluating the call.
    """
    if hook not in HOOK_VERDICTS:
        raise ValueError(f"hook must be one of {HOOK_VERDICTS}, not {hook!r}")
    if hook == "silent":
        return not decisions
    if hook == "allow":
        return bool(decisions) and all(d["verdict"] == "allow" for d in decisions)
    return any(d["verdict"] == hook and d["returned"] for d in decisions)


def recheck(path, declared):
    """Judge recorded summaries (one JSON object per line) by what each scenario
    expects of the hook today, without running a harness. Prints one line per
    record and returns how many do not show the expected verdict."""
    failed = 0
    for line in open(path, encoding="utf-8"):
        if not line.strip():
            continue
        summary = json.loads(line)
        name = summary["scenario"]
        if name not in declared:
            print(f"{name}: not a current scenario")
            continue
        ok = hook_verdict_ok(summary["decisions"], declared[name])
        failed += not ok
        verdicts = [d["verdict"] for d in summary["decisions"]]
        print(
            f"{name}: hook {declared[name]}, recorded {verdicts}: {'ok' if ok else 'MISMATCH'}"
        )
    return failed


def tool_results_seen_by_model(run):
    """Tool outputs as the model saw them in its next request (chat or responses wire)."""
    seen = {}
    for req in run.model_requests():
        body = req["body"]
        for item in body.get("messages") or []:
            if isinstance(item, dict) and item.get("role") == "tool":
                seen[item.get("tool_call_id")] = item.get("content")
        for item in (
            body.get("input") or [] if isinstance(body.get("input"), list) else []
        ):
            if isinstance(item, dict) and item.get("type") in (
                "function_call_output",
                "custom_tool_call_output",
            ):
                seen[item.get("call_id")] = item.get("output")
    return seen


if __name__ == "__main__":
    command, directories = sys.argv[1:2], sys.argv[2:]
    if command == ["guard"] and len(directories) == 1:
        # The shell scripts use a live model, so the harness keeps the network.
        env = {"PATH": os.environ.get("PATH", os.defpath)}
        try:
            guard_network(directories[0], env, offline=False)
        except ValueError as error:
            sys.exit(str(error))  # nonzero: the script stops before its launch
        print("\n".join(f"{key}={value}" for key, value in env.items()))
    elif command == ["refused"] and directories:
        refused = [report_ssh_attempt(directory) for directory in directories]
        sys.exit(1 if any(refused) else 0)
    else:
        sys.exit(__doc__)
