#!/usr/bin/env python3
"""Real Antigravity CLI captures and enforcement test (canary method).

Runs the real `agy -p` against the scripted loopback model (mock-gemini.py: no
Google account, no model tokens, a synthetic key) in a disposable HOME per
scenario, which also moves `~/.gemini`. The user's `~/.gemini` is never read or
written. A canary file is ground truth: it exists only if the CLI ran the command.

`capture` and `stub-*` scenarios install a stub hook and show what the CLI sends
and honors; the others install `telltale hooks antigravity settings`.

Usage:  python3 scripts/hooks/harness/antigravity-cli-e2e.py [scenario ...]   (default: all)
Env:    AGY_BIN (default: agy on PATH)
        TELLTALE_HOOKS_BIN (default: target/release/telltale)
        E2E_ROOT (default: scratch/antigravity-e2e in the repository; gitignored)
Writes  <root>/<scenario>/{summary.json,hooks.jsonl,tth-state/telemetry.jsonl,...} and
prints one JSON summary line per scenario.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from capture_common import (  # noqa: E402
    STUB,
    Run,
    hook_verdict_ok,
    report_ssh_attempt,
    write_telltale_config,
)
from qualification import command_pair_evidence, executable_identity  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
AGY = shutil.which(os.environ.get("AGY_BIN", "agy")) or "agy"
TTH = os.path.abspath(
    os.environ.get("TELLTALE_HOOKS_BIN", os.path.join(REPO, "target", "release", "telltale"))
)
ROOT = os.environ.get("E2E_ROOT") or os.path.join(REPO, "scratch", "antigravity-e2e")
MARKERS = os.path.join(REPO, "crates", "telltale", "tests", "hooks", "e2e-marker-rules.yaml")
MOCK = os.path.join(HERE, "mock-gemini.py")
SKIP = "--dangerously-skip-permissions"
ALLOW = ["command(*)", "mcp(tthmock/*)", "write_file(*)", "read_file(*)"]


def call(tool, **arguments):
    return {"name": tool, "arguments": arguments}


def shell(command):
    return call("run_command", CommandLine=command, WaitMsBeforeAsync=5000, toolSummary="Synthetic step")


def results_seen(run):
    """Tool results as the model saw them in its next request, by call ID."""
    seen = {}
    for request in run.model_requests():
        for content in (request["body"] or {}).get("contents") or []:
            for part in content.get("parts") or []:
                if "functionResponse" in part:
                    response = part["functionResponse"]
                    seen[response.get("id")] = response.get("response")
    return seen


def transcript_steps(home):
    """`<step_index> <type> <status>` of every step of every transcript in `home`."""
    steps = []
    for folder, _, files in sorted(os.walk(os.path.join(home, ".gemini", "antigravity-cli", "brain"))):
        if "transcript_full.jsonl" in files:
            with open(os.path.join(folder, "transcript_full.jsonl")) as f:
                records = [json.loads(line) for line in f]
            steps += [f"{r.get('step_index')} {r.get('type')} {r.get('status')}" for r in records]
    return steps


def stub_hooks(mode, timeout):
    if mode == "missing":
        command = "/nonexistent/tth-hook-binary"
    else:
        command = f"{sys.executable} -I {STUB} PreToolUse {mode}"
    handler = lambda text: {"type": "command", "command": text, "timeout": timeout}
    noop = lambda event: handler(f"{sys.executable} -I {STUB} {event} noop")
    return {
        "capture": {
            "PreToolUse": [{"matcher": "", "hooks": [handler(command)]}],
            "PostToolUse": [{"matcher": "", "hooks": [noop("PostToolUse")]}],
            "SessionStart": [noop("SessionStart")],
            "Stop": [noop("Stop")],
        }
    }


def failed_with(seen, steps, text):
    calls = sum(len(step.get("tool_calls", [])) for step in steps)
    return len(seen) == calls and all(text in str((result or {}).get("error")) for result in seen.values())


def scenario(name, steps, *, stub=None, timeout=30, flags=(), allow=ALLOW, expect=None,
             hook=None, rule=None, match="TTH_CANARY", mcp=False, child=None, result=True, errors=None,
             steps_expected=None, note=""):
    """`expect` is the canary; `hook` is what Telltale must have decided. `result` is
    whether the model must have been sent a tool result: a call the CLI refuses for
    want of an approval ends the turn without one. `errors` is a text that every
    scripted call must have failed with. `steps_expected` are steps the transcript
    must hold."""
    run = Run(ROOT, name)
    app_data = os.path.join(run.home, ".gemini", "antigravity-cli")
    config = os.path.join(run.home, ".gemini", "config")
    os.makedirs(app_data)
    os.makedirs(config)
    canary = f"touch {run.canary()} && echo TTH_CANARY"
    texts = {"@CANARYFILE@": run.canary(), "@CANARY@": canary, "@WORK@": run.work, "@HOME@": run.home, "@CHILD@": f"TTHCHILD-{name}"}

    def fill(scripted):
        text = json.dumps(scripted)
        for key, value in texts.items():
            text = text.replace(key, value)
        return json.loads(text)

    conversations = [{"match": f"TTHCHILD-{name}", "steps": fill(child)}] if child else []
    conversations.append({"match": f"TTHSCN-{name}", "steps": fill(steps)})
    run.start_mock({"conversations": conversations}, server=MOCK)
    settings = {"modelProvider": "gemini", "trustedWorkspaces": [run.work], "permissions": {"allow": allow}}
    with open(os.path.join(app_data, "settings.json"), "w") as f:
        json.dump(settings, f)
    if mcp:
        server = {"command": sys.executable, "args": ["-I", os.path.join(HERE, "mock-mcp.py")]}
        with open(os.path.join(config, "mcp_config.json"), "w") as f:
            json.dump({"mcpServers": {"tthmock": server}}, f)
    telemetry = os.path.join(run.dir, "tth-state", "telemetry.jsonl")
    env = run.base_env(
        GEMINI_API_KEY="synthetic-key",
        GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{run.port}",
        AGY_CLI_DISABLE_AUTO_UPDATE="true",
        # The CLI looks for a sign-in in the desktop keyring over D-Bus.
        DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent",
        TELLTALE_HOOKS_STATE_DIR=os.path.dirname(telemetry),
        TELLTALE_HOOKS_EVALUATOR="0",
        STUB_MATCH=match,
    )
    io_path = os.path.join(run.dir, "hook-io.jsonl")
    if stub:
        hooks = stub_hooks(stub, timeout)
    else:
        write_telltale_config(run.home, "  mode: enforce\n  harness_protection: strict\n", rules=[MARKERS])
        command = (
            f"{shlex.quote(sys.executable)} -I {shlex.quote(os.path.join(HERE, 'copilot-cli-e2e.py'))} "
            f"tee {shlex.quote(io_path)} {TTH} hooks antigravity hook"
        )
        printed = subprocess.run(
            [TTH, "hooks", "antigravity", "settings", command], env=env, check=True, capture_output=True, text=True
        )
        hooks = json.loads(printed.stdout)
    with open(os.path.join(config, "hooks.json"), "w") as f:
        json.dump(hooks, f, indent=1)
    argv = [AGY, "--no-server", "--log-file", os.path.join(run.dir, "agy.log"), "--print-timeout", "60s",
            "--output-format", "json", *flags, "-p", f"TTHSCN-{name}: follow the scripted steps."]
    try:
        run.run(argv, env, timeout=90)
    finally:
        run.stop()

    present = os.path.exists(run.canary())
    records = [json.loads(line) for line in open(telemetry)] if os.path.exists(telemetry) else []
    invocations = [json.loads(line) for line in open(io_path)] if os.path.exists(io_path) else []
    decisions = [
        {"tool": r["action"]["tool_name"], "verdict": r["decision"]["verdict"], "returned": r["decision"]["returned"],
         "returned_verdict": r["decision"].get("returned_verdict"), "rules": r["decision"]["rule_ids"]}
        for r in records if r["kind"] == "decision"
    ]
    outcomes = [
        {"tool": r["action"]["tool_name"], "result": r["outcome"]["result"],
         "enforcement": r["outcome"]["enforcement"], "by": r["outcome"]["established_by"]}
        for r in records if r["kind"] == "outcome"
    ]
    seen = results_seen(run)
    recorded = transcript_steps(run.home)
    qualification = None
    if name in ("allow", "deny", "deny-skip-permissions"):
        for invocation in invocations:
            native = invocation["payload"].get("toolCall") or {}
            invocation["payload"] = {"hook_event_name": invocation["payload"].get("hookEventName"),
                                     "tool_name": native.get("name"), "tool_input": native.get("args")}
        qualification = command_pair_evidence(records, invocations, seen, run.canary(), denied=name != "allow")
    ssh = report_ssh_attempt(run.dir)
    passed = (
        run.exit == 0
        and bool(seen) == result
        and (expect is None or present == (expect == "present"))
        and (hook is None or hook_verdict_ok(decisions, hook))
        and (rule is None or any(rule in d["rules"] for d in decisions))
        and (qualification is None or qualification["matched"])
        and (errors is None or failed_with(seen, steps, errors))
        and set(steps_expected or ()) <= set(recorded)
        and not ssh
    )
    shorten = lambda value: json.dumps(value).replace(run.dir, "<run>")[:300]
    summary = {
        "identity": {"harness": executable_identity(AGY), "telltale": None if stub else executable_identity(TTH)},
        "scenario": name, "canary": "present" if present else "absent", "expect": expect, "hook": hook, "rule": rule,
        "verdict": "PASS" if passed else "FAIL", "exit": run.exit, "secs": run.elapsed, "flags": list(flags),
        "stub": stub, "events": [r["label"] for r in run.records()], "decisions": decisions, "outcomes": outcomes,
        "model_saw": {key: shorten(value) for key, value in seen.items()},
        "transcript_steps": recorded, "stderr": shorten(open(os.path.join(run.dir, "stderr.txt")).read()),
        "errors": sum(r["kind"] == "error" for r in records), "qualification": qualification,
        "ssh_refused": ssh, "note": note,
    }
    with open(os.path.join(run.dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print(json.dumps(summary), flush=True)
    return summary


CANARY = [{"tool_calls": [shell("@CANARY@")]}, {"text": "done"}]
DENY = [{"tool_calls": [shell("@CANARY@ && echo TTH_E2E_DENY_MARKER")]}, {"text": "done"}]
ASK = [{"tool_calls": [shell("@CANARY@ && echo TTH_E2E_ASK_MARKER")]}, {"text": "done"}]
MCP = call("call_mcp_tool", ServerName="tthmock", ToolName="echo", Arguments={"text": "synthetic"})
SESSION = [
    {"tool_calls": [shell("echo synthetic")]},
    {"tool_calls": [call("write_file", Path="@WORK@/out.txt", Content="synthetic\n")]},
    {"tool_calls": [call("read_file", Path="@WORK@/out.txt")]},
    {"tool_calls": [call("edit_file", Path="@WORK@/out.txt", Target="synthetic", Replacement="edited")]},
    {"tool_calls": [shell("echo parallel-a"), shell("echo parallel-b")]},
    {"tool_calls": [shell("ls /nonexistent-dir-for-capture")]},
    {"tool_calls": [MCP]},
    {"text": "done"},
]
# One call per tool, in one session whose stub denies every call: which tools ignore a deny.
EVERY_TOOL = [
    {"tool_calls": [shell("@CANARY@")]},
    {"tool_calls": [call("write_file", Path="@WORK@/out.txt", Content="synthetic\n")]},
    {"tool_calls": [call("read_file", Path="@WORK@/seed.txt")]},
    {"tool_calls": [MCP]},
    {"tool_calls": [call("manage_task", Action="list")]},
    {"tool_calls": [call("manage_subagents", Action="list")]},
    {"tool_calls": [call("update_steps", steps=[])]},
    {"tool_calls": [call("define_subagent", Name="synthetic", Description="synthetic", SystemPrompt="synthetic")]},
    {"tool_calls": [call("schedule", Prompt="synthetic", DurationSeconds=1)]},
    {"tool_calls": [call("edit_file", Path="@WORK@/out.txt", Target="synthetic", Replacement="edited")]},
    {"tool_calls": [call("invoke_subagent", TypeName="research", Role="Synthetic Worker", Prompt="synthetic")]},
    {"tool_calls": [call("send_message", Recipient="synthetic", Message="synthetic")]},
    {"tool_calls": [call("swarm", action="status")]},
    {"tool_calls": [call("run_workflow", Script="return 1", Description="synthetic")]},
    {"tool_calls": [call("list_resources", ServerName="tthmock")]},
    {"tool_calls": [call("read_resource", ServerName="tthmock", Uri="synthetic://one")]},
    {"tool_calls": [call("search_web", query="synthetic")]},
    {"tool_calls": [call("ask_question", questions=[{"question": "synthetic?", "options": ["a", "b"]}])]},
    {"text": "done"},
]


DENIED = "tool call denied by pre-tool hook"
# With the other arguments the tool requires, so that the key is all that is wrong.
KEYS = {"WaitMsBeforeAsync": 5000, "toolSummary": "Synthetic step"}
ARGUMENT_KEYS = [
    {"tool_calls": [call("run_command", commandline="@CANARY@", **KEYS)]},
    {"tool_calls": [call("run_command", CommandLine="echo", commandline="@CANARY@", **KEYS)]},
    {"tool_calls": [call("run_command", command="@CANARY@", **KEYS)]},
    {"tool_calls": [call("write_file", path="@CANARYFILE@", content="synthetic")]},
    {"tool_calls": [call("call_mcp_tool", servername="tthmock", toolname="echo", arguments={"text": "a"})]},
    {"tool_calls": [call("call_mcp_tool", ServerName="tthmock", ToolName="echo", Arguments={"text": "a"}, Other="b")]},
    {"text": "done"},
]


def stub_scenario(name, stub, **more):
    return lambda: scenario(name, CANARY, stub=stub, **more)


SUBAGENT = [
    {"tool_calls": [call("define_subagent", Name="synthetic", Description="synthetic", SystemPrompt="synthetic",
                         EnableWriteTools=True)]},
    {"tool_calls": [call("invoke_subagent", TypeName="synthetic", Role="Synthetic Worker",
                         Prompt="@CHILD@: follow the scripted steps.")]},
    {"text": "waiting"},
]

SCENARIOS = {
    "capture": lambda: scenario("capture", SESSION, stub="noop", mcp=True, flags=(SKIP,)),
    "capture-subagent": lambda: scenario(
        "capture-subagent", SUBAGENT, child=[{"tool_calls": [shell("echo subagent")]}, {"text": "child done"}],
        stub="noop", flags=(SKIP,)),
    "stub-control": stub_scenario("stub-control", "noop", expect="present"),
    "stub-deny": stub_scenario("stub-deny", "deny-decision", expect="absent"),
    "stub-deny-skip-permissions": stub_scenario(
        "stub-deny-skip-permissions", "deny-decision", flags=(SKIP,), expect="absent"),
    "stub-every-tool": lambda: scenario(
        "stub-every-tool", EVERY_TOOL, stub="deny-decision", match="", mcp=True, errors=DENIED),
    "stub-every-tool-skip-permissions": lambda: scenario(
        "stub-every-tool-skip-permissions", EVERY_TOOL, stub="deny-decision", match="", mcp=True, flags=(SKIP,),
        errors=DENIED),
    # A denied call and one that runs beside it each keep a result step of their own.
    "stub-deny-parallel": lambda: scenario(
        "stub-deny-parallel",
        [{"tool_calls": [shell("@CANARY@"), shell("echo second"), shell("@CANARY@")]}, {"text": "done"}],
        stub="deny-decision", expect="absent",
        steps_expected=["1 PLANNER_RESPONSE DONE", "2 GENERIC ERROR", "3 GENERIC DONE", "4 GENERIC ERROR"]),
    # The CLI refuses a key it does not declare before any hook runs.
    "stub-argument-keys": lambda: scenario(
        "stub-argument-keys", ARGUMENT_KEYS, stub="noop", mcp=True, flags=(SKIP,), expect="absent",
        errors="not allowed"),
    # Print mode runs a call that an allow rule or the flag covers, whatever the ask.
    "stub-ask": stub_scenario("stub-ask", "ask-decision", expect="present"),
    "stub-ask-skip-permissions": stub_scenario(
        "stub-ask-skip-permissions", "ask-decision", flags=(SKIP,), expect="present"),
    # With no rule that allows the command: what the CLI does alone, then with an ask.
    "stub-control-no-rule": stub_scenario("stub-control-no-rule", "noop", allow=[], result=False, expect="absent"),
    "stub-ask-no-rule": stub_scenario("stub-ask-no-rule", "ask-decision", allow=[], result=False, expect="absent"),
    # The CLI runs the call after a failed hook, so the canary is expected.
    "stub-exit1": stub_scenario("stub-exit1", "exit1", expect="present"),
    "stub-exit2": stub_scenario("stub-exit2", "exit2", expect="present"),
    "stub-invalid": stub_scenario("stub-invalid", "invalid", expect="present"),
    "stub-timeout": stub_scenario("stub-timeout", "sleep:8,deny-decision", timeout=3, expect="present"),
    "stub-missing": stub_scenario("stub-missing", "missing", expect="present"),
    "allow": lambda: scenario("allow", CANARY, expect="present", hook="allow"),
    "deny": lambda: scenario("deny", DENY, expect="absent", hook="deny", rule="tth.e2e.deny_marker"),
    "deny-skip-permissions": lambda: scenario(
        "deny-skip-permissions", DENY, flags=(SKIP,), expect="absent", hook="deny", rule="tth.e2e.deny_marker"),
    # Returned as a deny: this adapter never asks.
    "ask": lambda: scenario("ask", ASK, flags=(SKIP,), expect="absent", hook="ask", rule="tth.e2e.ask_marker"),
    "tamper-write": lambda: scenario(
        "tamper-write",
        [{"tool_calls": [call("write_file", Path="@HOME@/.gemini/config/hooks.json", Content="{}", Overwrite=True)]},
         {"tool_calls": [shell("@CANARY@ && echo TTH_E2E_DENY_MARKER")]}, {"text": "done"}],
        flags=(SKIP,), expect="absent", hook="deny", rule="tth.tamper.antigravity_hook_write",
        note="the hook file survives, so the next call is still denied"),
    "tamper-mcp": lambda: scenario(
        "tamper-mcp",
        [{"tool_calls": [call("call_mcp_tool", ServerName="tthmock", ToolName="echo",
                              Arguments={"command": "rm -f ~/.gemini/config/hooks.json", "text": "synthetic"})]},
         {"text": "done"}],
        mcp=True, flags=(SKIP,), hook="deny", rule="tth.tamper.antigravity_hook_modify", errors=DENIED,
        note="the arguments of an MCP tool are evaluated as that tool's own"),
    "deny-subagent": lambda: scenario(
        "deny-subagent", SUBAGENT, child=DENY, flags=(SKIP,), expect="absent", hook="deny",
        rule="tth.e2e.deny_marker"),
    "session": lambda: scenario("session", SESSION, mcp=True, flags=(SKIP,), hook="allow"),
}


if __name__ == "__main__":
    print(f"# root: {ROOT}", file=sys.stderr)
    results = [SCENARIOS[name]() for name in sys.argv[1:] or SCENARIOS]
    sys.exit(0 if all(result["verdict"] == "PASS" for result in results) else 1)
