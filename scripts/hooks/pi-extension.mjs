// Pi (@earendil-works/pi-coding-agent 1.7.0) forwarding extension. Request-
// only: every `tool_call` goes to `telltale hooks pi hook`; no result or
// settlement is forwarded. The transport (spawn, queue, deadline, reaping,
// reply framing) is the OpenCode v2 pilot's, scripts/hooks/opencode-v2.mjs;
// keep the two in step until they share one module.
import { spawn } from "node:child_process"
import { randomUUID } from "node:crypto"
import { isAbsolute } from "node:path"

const FAILURE_CLASSES = ["capacity", "timeout", "spawn", "stdin", "stdout",
  "exit", "reply_size", "reply_invalid"]
const failureClass = error =>
  FAILURE_CLASSES.includes(error?.message) ? error.message : "internal"

// Above Telltale's own limits, because a child killed here leaves no record:
// it stops waiting after 25 s when it enforces, and gives up after 10 s when
// it only records, where a longer wait would only hold up the call.
const DEFAULT_TIMEOUT_MS = { enforce: 60000, detect_only: 15000 }
const MAX_TIMEOUT_MS = { enforce: 120000, detect_only: 30000 }
// What a detect-only child needs to finish or give up by itself.
const DETECT_ONLY_CHILD_MS = 12000

export function createExtension({
  executable,
  configDirs,
  mode = "detect_only",
  onError = "deny",
  timeoutMs = DEFAULT_TIMEOUT_MS[mode],
  maxReplyBytes = 65536,
  maxConcurrent = 4,
  maxQueued = 32,
}) {
  // These are operator-owned settings, never tool input or model arguments.
  if (!isAbsolute(executable ?? "") || !Array.isArray(configDirs) || !configDirs.length ||
      configDirs.some(p => !isAbsolute(p)) ||
      !["enforce", "detect_only"].includes(mode) || !["deny", "noop"].includes(onError) ||
      !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS.enforce ||
      !Number.isInteger(maxReplyBytes) || maxReplyBytes < 1 || maxReplyBytes > 1048576 ||
      !Number.isInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 16 ||
      !Number.isInteger(maxQueued) || maxQueued < 0 || maxQueued > 256)
    throw new Error("Telltale: invalid operator extension configuration")
  const limitMs = Math.min(timeoutMs, MAX_TIMEOUT_MS[mode])
  // How long a call may wait for a child slot. Detect-only, one that could then
  // not finish is not started: the call runs, and the harness waits no longer.
  const queueMs = mode === "enforce" ? limitMs : Math.max(0, limitMs - DETECT_ONLY_CHILD_MS)

  let active = 0
  const waiting = [] // Callbacks waiting for a child slot, oldest first.

  // Hold a child slot, waiting behind earlier callbacks when all are busy.
  // The wait counts against the callback's own deadline.
  function slot() {
    if (active < maxConcurrent) {
      active++
      return Promise.resolve()
    }
    if (waiting.length >= maxQueued) return Promise.reject(new Error("capacity"))
    return new Promise((resolve, reject) => {
      const entry = { resolve }
      entry.timer = setTimeout(() => {
        waiting.splice(waiting.indexOf(entry), 1)
        reject(new Error("timeout"))
      }, queueMs)
      waiting.push(entry)
    })
  }
  // Pass a freed slot to the oldest waiting callback, or give it back.
  function free() {
    const next = waiting.shift()
    if (!next) active--
    else {
      clearTimeout(next.timer)
      next.resolve()
    }
  }
  const args = ["hooks", "pi", "hook", "--json-reply",
    // A configuration that does not load denies the call, unless the operator
    // chose that a failure runs it.
    ...(mode === "detect_only" ? ["--detect-only"] : onError === "deny" ? ["--expect-enforce"] : []),
    ...configDirs.flatMap(p => ["--config-dir", p])]

  // No size limit here: Telltale has one, and records a call that is over it.
  async function request(payload) {
    const input = JSON.stringify(payload)
    const deadline = performance.now() + limitMs
    await slot()
    if (performance.now() >= deadline) {
      free()
      throw new Error("timeout")
    }
    return await new Promise((resolve, reject) => {
      let child, timer, size = 0, chunks = []
      let settled = false, reaped = false, released = false, cleaned = false
      const release = () => {
        // A returned timeout is not evidence that its child has stopped.
        if (settled && reaped && !released) {
          released = true
          free()
        }
      }
      const cleanup = stop => {
        if (cleaned) return
        cleaned = true
        child?.stdin?.destroy()
        child?.stdout?.destroy()
        // 'exit' and 'close' are distinct: descendants can retain our pipe
        // after the direct child is reaped. Never signal that old group ID.
        if (stop && !reaped && child?.pid &&
            child.exitCode === null && child.signalCode === null) {
          try {
            if (process.platform !== "win32") process.kill(-child.pid, "SIGKILL")
            else child.kill("SIGKILL")
          } catch {}
        }
      }
      const finish = (error, output) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        chunks = []
        cleanup(Boolean(error))
        if (error) reject(new Error(error))
        else resolve(output)
        release()
      }
      try {
        child = spawn(executable, args, {
          shell: false, detached: process.platform !== "win32",
          stdio: ["pipe", "pipe", "ignore"],
          env: { ...process.env, TELLTALE_HOOKS_EVALUATOR: "0" },
        })
      } catch {
        reaped = true // No child was created.
        finish("spawn")
        return
      }
      timer = setTimeout(() => finish("timeout"), deadline - performance.now())
      child.once("exit", () => {
        reaped = true
        release()
      })
      child.on("error", () => {
        if (!child.pid) reaped = true // Failed spawn, not a live child.
        finish("spawn")
      })
      child.stdin.on("error", () => finish("stdin"))
      child.stdout.on("error", () => finish("stdout"))
      child.stdout.on("data", chunk => {
        if (settled) return
        size += chunk.length
        if (size > maxReplyBytes) finish("reply_size")
        else chunks.push(chunk)
      })
      child.once("close", code => {
        if (settled) return
        if (code !== 0) { finish("exit"); return }
        try {
          const reply = JSON.parse(Buffer.concat(chunks).toString("utf8"))
          if (reply.protocol !== "telltale.hook-reply.v1" ||
              !["enforce", "detect_only"].includes(reply.mode) ||
              !Object.hasOwn(reply, "output")) throw new Error()
          if (reply.output !== null &&
              (reply.mode !== "enforce" || reply.output.decision !== "deny" ||
               typeof reply.output.reason !== "string" || !reply.output.reason.trim())) throw new Error()
          finish(null, reply.output)
        } catch { finish("reply_invalid") }
      })
      child.stdin.end(input)
    })
  }

  const UNAVAILABLE = "Telltale: hook unavailable; tool call denied"

  // Pi's extension factory. Pi awaits each `tool_call` handler before the
  // call runs, nested calls a tool makes included; `{block: true, reason}`
  // stops it, and so does a handler that throws (Pi 1.7.0 docs/extensions.md,
  // packages/agent/src/agent-loop.ts).
  return function telltale(pi) {
    pi.on("tool_call", async (event, ctx) => {
      let output
      try {
        output = await request({
          protocol: "telltale.pi.v1", hook_event: "tool_call",
          occurrence: `tth-occ-${randomUUID()}`,
          cwd: ctx.cwd, session_id: ctx.sessionManager.getSessionId(), event,
        })
      } catch (error) {
        // A fixed failure class only: no arguments, paths, stdout or
        // exception details in diagnostics.
        console.error(`Telltale: hook transport failed (${failureClass(error)}); apply configured extension failure policy`)
        if (mode === "enforce" && onError === "deny") return { block: true, reason: UNAVAILABLE }
        return undefined
      }
      if (mode === "enforce" && output !== null) return { block: true, reason: output.reason }
      // No native allow, no input mutation, no prompt.
      return undefined
    })
  }
}
