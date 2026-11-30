"""Build a synthetic OpenClaw agent store from a Pi-format JSONL session.

Usage: make_openclaw_store.py <source.jsonl> <session-id> <out.sqlite>

Regenerate (from the repository root):
  python3 tests/fixtures/session_stores/openclaw/agent-store/make_openclaw_store.py \
    <pi-format.jsonl> <session-id> <out.sqlite>
The committed stores were built from the Pi UC-001 and benign baseline JSONL fixtures.

Rows follow transcript_events at openclaw/openclaw b8952d47
(src/state/openclaw-agent-schema.sql). Every entry is stored as event_json.
"""

import json
import os
import sqlite3
import sys

SCHEMA = """
CREATE TABLE transcript_events (
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  event_json TEXT,
  created_at INTEGER NOT NULL,
  event_zstd BLOB,
  event_utf8_bytes INTEGER,
  navigation_json TEXT,
  PRIMARY KEY (session_id, seq),
  CHECK ((event_json IS NULL) <> (event_zstd IS NULL))
) STRICT;
"""


def main(source, session_id, out):
    entries = [
        json.loads(line) for line in open(source, encoding="utf-8") if line.strip()
    ]
    for entry in entries:
        if entry.get("type") == "session":
            entry["id"] = session_id
    if os.path.exists(out):
        os.remove(out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    connection = sqlite3.connect(out)
    connection.execute("PRAGMA journal_mode = DELETE")
    connection.executescript(SCHEMA)
    for seq, entry in enumerate(entries):
        text = json.dumps(entry, separators=(",", ":"), ensure_ascii=False)
        connection.execute(
            "INSERT INTO transcript_events (session_id, seq, event_json, created_at, event_utf8_bytes)"
            " VALUES (?, ?, ?, ?, ?)",
            (session_id, seq, text, 1777293600000 + seq, len(text.encode("utf-8"))),
        )
    connection.commit()
    connection.execute("VACUUM")
    connection.close()


if __name__ == "__main__":
    main(*sys.argv[1:])
