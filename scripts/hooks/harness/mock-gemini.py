#!/usr/bin/env python3
"""Scripted Gemini API model server for harness captures (capture tooling only).

The Gemini counterpart of mock-model.py: a real harness that takes a Gemini API
base URL runs exact, repeatable tool calls with no model, account or real key.

Serves POST .../models/<model>:generateContent and :streamGenerateContent (SSE),
:countTokens, and GET .../models. Every request is appended to <log> with its
body, never its headers, so no key is recorded.

The script has mock-model.py's form. A request is matched to the first
conversation whose marker occurs in its user text, and gets a scripted step only
if it offers tools: a harness also asks for titles and summaries. The step is
the number of earlier model turns that made calls after the marker.

Usage: mock-gemini.py <script.json> <request-log.jsonl> <port-file>
Binds 127.0.0.1 on an ephemeral port and writes the port to <port-file>.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPT_PATH, LOG_PATH, PORT_FILE = sys.argv[1:4]
USAGE = {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15}


def parts_of(content):
    return [part for part in content.get("parts") or [] if isinstance(part, dict)]


def plan(body):
    with open(SCRIPT_PATH, encoding="utf-8") as f:
        script = json.load(f)
    contents = [c for c in body.get("contents") or [] if isinstance(c, dict)]
    default = {"text": script.get("default_text", "ok")}
    if not body.get("tools"):
        return default, None, None
    for index, conversation in enumerate(script.get("conversations", [])):
        start = next(
            (at for at, content in enumerate(contents) if content.get("role") != "model"
             and any(conversation["match"] in str(part.get("text", "")) for part in parts_of(content))),
            None,
        )
        if start is None:
            continue
        step = sum(any("functionCall" in part for part in parts_of(content))
                   for content in contents[start:] if content.get("role") == "model")
        steps = conversation["steps"]
        return (steps[step] if step < len(steps) else {"text": "done"}), index, step
    return default, None, None


def reply(step, index, number):
    parts = [{"text": step["text"]}] if step.get("text") else []
    for n, call in enumerate(step.get("tool_calls", [])):
        parts.append({"functionCall": {"id": f"call_{index}_{number}_{n}", "name": call["name"],
                                       "args": call.get("arguments", {})}})
    return {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
            "usageMetadata": USAGE, "modelVersion": "mock-model"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _log(self, body, decision):
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.time(), "path": self.path.split("?")[0], "body": body,
                                "reply": decision}) + "\n")

    def _send(self, code, data, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._log(None, None)
        if self.path.split("?")[0].endswith("/models"):
            self._send(200, json.dumps({"models": []}).encode())
        else:
            self._send(404, b'{"error":{"code":404,"message":"not found"}}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        if path.endswith(":countTokens"):
            self._log(body, "countTokens")
            self._send(200, b'{"totalTokens":10}')
            return
        step, index, number = plan(body)
        self._log(body, {"conv": index, "step": number, "step_body": step})
        answer = json.dumps(reply(step, index, number))
        if path.endswith(":streamGenerateContent"):
            self._send(200, f"data: {answer}\r\n\r\n".encode(), "text/event-stream")
        elif path.endswith(":generateContent"):
            self._send(200, answer.encode())
        else:
            self._send(404, b'{"error":{"code":404,"message":"unsupported path"}}')


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    with open(PORT_FILE, "w") as f:
        f.write(str(server.server_address[1]))
    server.serve_forever()
