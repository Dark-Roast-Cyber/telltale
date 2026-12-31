// Actual child processes, not live-harness qualification. The only substituted
// boundaries are the executable and Pi's extension API object; the
// extension's spawning, framing and limits run.
import { test } from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { createExtension } from "../scripts/hooks/pi-extension.mjs"

function executable(t, body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tth-pi-extension-"))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, "hook")
  fs.writeFileSync(file, `#!${process.execPath}\n${body}`, { mode: 0o700 })
  return file
}

async function callback(options, sessionId = () => "synthetic-session") {
  let before
  const extension = createExtension({ configDirs: ["/synthetic/config"], ...options })
  extension({ on: (name, fn) => { assert.equal(name, "tool_call"); before = fn } })
  const ctx = { cwd: "/synthetic/work", sessionManager: { getSessionId: sessionId } }
  return call => before(call, ctx)
}
const event = { type: "tool_call", toolName: "bash", toolCallId: "call_1", input: { command: "ls" } }
const UNAVAILABLE = { block: true, reason: "Telltale: hook unavailable; tool call denied" }
const noop = `process.stdin.resume();process.stdin.on('end',()=>console.log(JSON.stringify({
  protocol:'telltale.hook-reply.v1',mode:'enforce',output:null})))`

async function waitFor(check) {
  const deadline = performance.now() + 5000
  for (;;) {
    try { return await check() } catch (error) {
      if (performance.now() >= deadline) throw error
      await new Promise(resolve => setTimeout(resolve, 10))
    }
  }
}

test("a framed noop leaves native permissions unchanged", async t => {
  const before = await callback({ executable: executable(t, noop), mode: "enforce" })
  assert.equal(await before(event), undefined)
})

test("a framed deny throws its reason", async t => {
  const before = await callback({ executable: executable(t, `console.log(JSON.stringify({
    protocol:'telltale.hook-reply.v1',mode:'enforce',output:{decision:'deny',reason:'marker denied'}}));
    process.stdin.resume()`), mode: "enforce" })
  assert.deepEqual(await before(event), { block: true, reason: "marker denied" })
})

test("empty output is not a successful noop", async t => {
  const before = await callback({ executable: executable(t, "process.stdin.resume()"), mode: "enforce" })
  assert.deepEqual(await before(event), UNAVAILABLE)
})

test("missing executable denies under the explicit failure policy", async () => {
  const before = await callback({ executable: "/nonexistent/telltale-pi", mode: "enforce" })
  assert.deepEqual(await before(event), UNAVAILABLE)
})

test("invalid and oversized replies deny without leaking reply text", async t => {
  const before = await callback({ executable: executable(t, "console.log('SECRET'.repeat(10000));process.stdin.resume()"),
    mode: "enforce", maxReplyBytes: 100 })
  assert.deepEqual(await before(event), UNAVAILABLE)
})

test("an explicit native allow is not a valid extension reply", async t => {
  const before = await callback({ executable: executable(t, `console.log(JSON.stringify({
    protocol:'telltale.hook-reply.v1',mode:'enforce',output:{decision:'allow'}}));process.stdin.resume()`),
    mode: "enforce" })
  assert.deepEqual(await before(event), UNAVAILABLE)
})

test("a nonzero child exit is not a successful noop", async t => {
  const before = await callback({ executable: executable(t, "process.stdin.resume();process.exitCode=1"), mode: "enforce" })
  assert.deepEqual(await before(event), UNAVAILABLE)
})

test("a timed-out child is killed and the capacity slot is reusable", async t => {
  const pidfile = path.join(os.tmpdir(), `tth-pid-${process.pid}.json`)
  t.after(() => fs.rmSync(pidfile, { force: true }))
  const before = await callback({ executable: executable(t,
    `require('fs').writeFileSync(${JSON.stringify(pidfile)},String(process.pid));setInterval(()=>{},1000)`),
    mode: "enforce", timeoutMs: 2000, maxConcurrent: 1 })
  assert.deepEqual(await before(event), UNAVAILABLE)
  const pid = Number(fs.readFileSync(pidfile))
  await waitFor(() => assert.throws(() => process.kill(pid, 0), { code: "ESRCH" }))
  assert.deepEqual(await before(event), UNAVAILABLE)
  const second = Number(fs.readFileSync(pidfile))
  assert.notEqual(pid, second)
  await waitFor(() => assert.throws(() => process.kill(second, 0), { code: "ESRCH" }))
})

test("late inherited pipe closure cannot delay the caller or signal an exited group", { timeout: 8000 }, async t => {
  const file = executable(t, "")
  const pidfile = file + ".pid", release = file + ".release"
  const holder = `
    const fs=require('fs');
    const watcher=fs.watch(${JSON.stringify(path.dirname(file))},()=>{
      if(fs.existsSync(${JSON.stringify(release)}))process.exit(0)
    });
    setTimeout(()=>process.exit(0),4000);
  `
  fs.writeFileSync(file, `#!${process.execPath}
    const fs=require('fs'),{spawn}=require('child_process');
    process.stdin.resume();process.stdin.on('end',()=>{
      fs.writeFileSync(${JSON.stringify(pidfile)},String(process.pid));
      const child=spawn(process.execPath,['-e',${JSON.stringify(holder)}],
        {detached:true,stdio:['ignore',process.stdout,'ignore']});
      child.unref();
      console.log(JSON.stringify({protocol:'telltale.hook-reply.v1',mode:'enforce',output:null}));
      process.exit(0);
    });
  `)
  const realKill = process.kill.bind(process), signals = []
  t.mock.method(process, "kill", (pid, signal) => {
    if (pid < 0 && signal === "SIGKILL") {
      signals.push(pid)
      return true // Observe the unsafe attempt without signaling an old group.
    }
    return realKill(pid, signal)
  })
  const before = await callback({ executable: file, mode: "enforce", timeoutMs: 1000 })
  const start = performance.now()
  const denied = before(event).then(result => assert.deepEqual(result, UNAVAILABLE))
  try {
    await waitFor(() => {
      const pid = Number(fs.readFileSync(pidfile))
      assert.throws(() => realKill(pid, 0), { code: "ESRCH" })
    })
    await denied
    assert.ok(performance.now() - start < 3000, "caller waited for the inherited pipe")
    assert.deepEqual(signals, [], "a known-exited child/group must never be signaled")
  } finally {
    fs.writeFileSync(release, "")
  }
})

test("a deadline does not release capacity while the child remains unreaped", { timeout: 8000 }, async t => {
  const file = executable(t, "")
  const pidfile = file + ".pid", release = file + ".release", launches = file + ".launches"
  fs.writeFileSync(file, `#!${process.execPath}
    const fs=require('fs');
    fs.appendFileSync(${JSON.stringify(launches)},'x');
    process.stdin.resume();process.stdin.on('end',()=>{
      if(fs.existsSync(${JSON.stringify(release)})){
        console.log(JSON.stringify({protocol:'telltale.hook-reply.v1',mode:'enforce',output:null}));
        return;
      }
      fs.writeFileSync(${JSON.stringify(pidfile)},String(process.pid));
      fs.watch(${JSON.stringify(path.dirname(file))},()=>{
        if(fs.existsSync(${JSON.stringify(release)}))process.exit(0)
      });
      setTimeout(()=>process.exit(0),4000);
    });
  `)
  const realKill = process.kill.bind(process)
  // Substitute delayed/failed OS cleanup, not the extension or the child process.
  t.mock.method(process, "kill", (pid, signal) => {
    if (signal === "SIGKILL" && fs.existsSync(pidfile) &&
        pid === -Number(fs.readFileSync(pidfile))) return true
    return realKill(pid, signal)
  })
  const before = await callback({ executable: file, mode: "enforce", timeoutMs: 1000, maxConcurrent: 1 })
  const start = performance.now()
  try {
    assert.deepEqual(await before(event), UNAVAILABLE)
    assert.ok(performance.now() - start < 3000, "caller waited for reaping")
    const pid = Number(fs.readFileSync(pidfile))
    assert.equal(realKill(pid, 0), true, "the child must still be live in this regression")
    assert.deepEqual(await before(event), UNAVAILABLE)
    // The second call waited in the queue until its own deadline.
    assert.equal(fs.readFileSync(launches, "utf8"), "x", "deadline freed an unreaped slot")
    fs.writeFileSync(release, "")
    await waitFor(() => assert.throws(() => realKill(pid, 0), { code: "ESRCH" }))
    await waitFor(async () => assert.equal(await before(event), undefined))
  } finally {
    fs.writeFileSync(release, "")
  }
})

test("with no queue, a call over capacity takes the failure policy without waiting", async t => {
  const file = executable(t, "")
  const launched = file + ".launched"
  fs.writeFileSync(file, `#!${process.execPath}
    require('fs').writeFileSync(${JSON.stringify(launched)},'');setInterval(()=>{},1000)`)
  const before = await callback({ executable: file,
    mode: "enforce", timeoutMs: 1000, maxConcurrent: 1, maxQueued: 0 })
  const first = before(event).then(() => "first")
  await waitFor(() => assert.ok(fs.existsSync(launched)))
  const second = before(event).then(() => "second")
  assert.equal(await Promise.race([first, second]), "second")
  await first
})

test("calls over capacity wait for a slot and are all forwarded, one at a time", async t => {
  const file = executable(t, "")
  const running = file + ".running", log = file + ".log"
  fs.writeFileSync(file, `#!${process.execPath}
    const fs=require('fs');
    fs.appendFileSync(${JSON.stringify(log)},fs.existsSync(${JSON.stringify(running)})?'overlap ':'x');
    fs.writeFileSync(${JSON.stringify(running)},'');
    process.stdin.resume();process.stdin.on('end',()=>setTimeout(()=>{
      fs.rmSync(${JSON.stringify(running)});
      console.log(JSON.stringify({protocol:'telltale.hook-reply.v1',mode:'enforce',output:null}));
    },100));
  `)
  const before = await callback({ executable: file, mode: "enforce", maxConcurrent: 1, maxQueued: 2 })
  assert.deepEqual(await Promise.all([before(event), before(event), before(event)]),
    [undefined, undefined, undefined])
  assert.equal(fs.readFileSync(log, "utf8"), "xxx")
})

test("a call beyond the queue takes the failure policy without waiting", async t => {
  const before = await callback({ executable: executable(t, "setInterval(()=>{},1000)"),
    mode: "enforce", timeoutMs: 500, maxConcurrent: 1, maxQueued: 1 })
  const running = before(event).then(() => "running")
  const queued = before(event).then(() => "queued")
  const beyond = before(event).then(() => "beyond")
  assert.equal(await Promise.race([running, queued, beyond]), "beyond")
  await Promise.all([running, queued])
})

test("a queue size outside its bounds is refused when the extension is created", () => {
  assert.throws(() => createExtension({ executable: "/synthetic/telltale", configDirs: ["/synthetic/config"],
    maxQueued: 257 }), /invalid operator extension configuration/)
})

test("Telltale is told to deny on a broken configuration only where a failure denies", async t => {
  const file = executable(t, "")
  fs.writeFileSync(file, `#!${process.execPath}
    require('fs').writeFileSync(${JSON.stringify(file + ".args")},JSON.stringify(process.argv.slice(2)));${noop}`)
  for (const [mode, onError, flags] of [
    ["enforce", "deny", ["--expect-enforce"]],
    ["enforce", "noop", []],
    ["detect_only", "deny", ["--detect-only"]],
    ["detect_only", "noop", ["--detect-only"]],
  ]) {
    const before = await callback({ executable: file, mode, onError })
    assert.equal(await before(event), undefined)
    assert.deepEqual(JSON.parse(fs.readFileSync(file + ".args", "utf8")),
      ["hooks", "pi", "hook", "--json-reply", ...flags, "--config-dir", "/synthetic/config"])
  }
})

test("a call of several megabytes reaches Telltale whole in both modes", async t => {
  const file = executable(t, "")
  fs.writeFileSync(file, `#!${process.execPath}
    let size=0;process.stdin.on('data',c=>size+=c.length);process.stdin.on('end',()=>{
      require('fs').writeFileSync(${JSON.stringify(file + ".size")},String(size));
      console.log(JSON.stringify({protocol:'telltale.hook-reply.v1',mode:'enforce',output:null}))})`)
  const command = "x".repeat(3 << 20)
  for (const mode of ["enforce", "detect_only"]) {
    fs.rmSync(file + ".size", { force: true })
    const before = await callback({ executable: file, mode })
    assert.equal(await before({ ...event, input: { command } }), undefined)
    assert.ok(Number(fs.readFileSync(file + ".size", "utf8")) > command.length, mode)
  }
})

test("the default deadline outlasts Telltale's own: 25 s enforcing, 10 s detect-only", async t => {
  const delays = [], real = globalThis.setTimeout
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...rest) => { delays.push(ms); return real(fn, ms, ...rest) })
  const longest = async options => {
    delays.length = 0
    await (await callback({ executable: executable(t, noop), ...options }))(event)
    return Math.max(...delays)
  }
  assert.ok(await longest({ mode: "enforce" }) > 50000)
  const detect = await longest({ mode: "detect_only" })
  assert.ok(detect > 12000 && detect <= 15000, `${detect}`)
  // A limit chosen for enforcing does not hold up a call that is only watched.
  assert.ok(await longest({ mode: "detect_only", timeoutMs: 60000 }) <= 30000)
})

test("detect-only starts no child that has no time to finish", async t => {
  const file = executable(t, "")
  fs.writeFileSync(file, `#!${process.execPath}
    require('fs').appendFileSync(${JSON.stringify(file + ".log")},'x');setInterval(()=>{},1000)`)
  // 12 s are a child's own; what is left of the limit is for the queue.
  const before = await callback({ executable: file, timeoutMs: 12300, maxConcurrent: 1 })
  const start = performance.now()
  const first = before(event)
  assert.equal(await before(event), undefined)
  assert.ok(performance.now() - start < 5000, "the second call waited out the first")
  assert.equal(await first, undefined)
  assert.ok(performance.now() - start >= 12000, "the first call lost its time to the queue")
  assert.equal(fs.readFileSync(file + ".log", "utf8"), "x")
})

test("detect-only runs the call whatever fails", async t => {
  const big = { ...event, input: { command: "x".repeat(3 << 20) } }
  const cases = {
    "missing executable": "/nonexistent/telltale",
    "not executable": path.dirname(executable(t, "")),
    "exit 1": executable(t, "process.exit(1)"),
    "exit 2, stdin unread": executable(t, "require('fs').closeSync(0);process.exit(2)"),
    crash: executable(t, "process.kill(process.pid,'SIGKILL')"),
    "empty reply": executable(t, "process.stdin.resume()"),
    "malformed reply": executable(t, "console.log('invalid');process.stdin.resume()"),
    "oversized reply": executable(t, "console.log('x'.repeat(100000));process.stdin.resume()"),
    "a deny that should not come": executable(t, `process.stdin.resume();console.log(JSON.stringify({
      protocol:'telltale.hook-reply.v1',mode:'enforce',output:{decision:'deny',reason:'no'}}))`),
    "no answer": executable(t, "setInterval(()=>{},1000)"),
  }
  for (const [name, file] of Object.entries(cases)) {
    // onError is for enforcing: its strict value changes nothing here.
    const before = await callback({ executable: file, onError: "deny",
      timeoutMs: name === "no answer" ? 300 : 15000 })
    assert.equal(await before(event), undefined, name)
    assert.equal(await before(big), undefined, `${name}, large call`)
  }
  const circular = { ...event, input: {} }
  circular.input.self = circular
  const before = await callback({ executable: cases["no answer"], timeoutMs: 300, maxConcurrent: 1, maxQueued: 0 })
  assert.equal(await before(circular), undefined, "a call that is not JSON")
  assert.deepEqual(await Promise.all([before(event), before(event)]), [undefined, undefined], "queue full")
})

test("identical calls get independent occurrence IDs", async t => {
  const file = executable(t, `let input='';process.stdin.on('data',c=>input+=c);process.stdin.on('end',()=>{
    const p=JSON.parse(input);console.log(JSON.stringify({protocol:'telltale.hook-reply.v1',mode:'enforce',
    output:{decision:'deny',reason:p.occurrence}}))})`)
  const before = await callback({ executable: file, mode: "enforce" })
  const results = await Promise.all([before(event), before(event)])
  assert.match(results[0].reason, /^tth-occ-/)
  assert.notEqual(results[0].reason, results[1].reason)
})

test("the request carries Pi's event unchanged with the session and directory", async t => {
  const out = path.join(os.tmpdir(), `tth-pi-request-${process.pid}.json`)
  t.after(() => fs.rmSync(out, { force: true }))
  const file = executable(t, `let input='';process.stdin.on('data',c=>input+=c);process.stdin.on('end',()=>{
    require('fs').writeFileSync(${JSON.stringify(out)},input);
    console.log(JSON.stringify({protocol:'telltale.hook-reply.v1',mode:'enforce',output:null}))})`)
  const before = await callback({ executable: file, mode: "enforce" })
  const nested = { type: "tool_call", toolName: "tthmock_echo", toolCallId: "call_1/1",
    parentToolCallId: "call_1", input: { text: "synthetic" } }
  assert.equal(await before(nested), undefined)
  const request = JSON.parse(fs.readFileSync(out, "utf8"))
  assert.equal(request.protocol, "telltale.pi.v1")
  assert.equal(request.hook_event, "tool_call")
  assert.equal(request.session_id, "synthetic-session")
  assert.equal(request.cwd, "/synthetic/work")
  assert.deepEqual(request.event, nested)
})

test("a session the extension cannot read takes the failure policy", async t => {
  const before = await callback({ executable: executable(t, noop), mode: "enforce" },
    () => { throw new Error("SECRET session detail") })
  assert.deepEqual(await before(event), UNAVAILABLE)
})

test("a detect-only reply is a no-op", async t => {
  const before = await callback({ executable: executable(t, `console.log(JSON.stringify({
    protocol:'telltale.hook-reply.v1',mode:'detect_only',output:null}));process.stdin.resume()`) })
  assert.equal(await before(event), undefined)
})
