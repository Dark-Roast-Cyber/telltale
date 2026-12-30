# MCP Tool Inventory

Telltale emits MCP inventory as `activity` events when `telltale scan --emit-activity` or `telltale watch --emit-activity` is enabled.
These are native Event 3.0 activity events; historical event imports do not use this inventory path.

The first implementation is static and local-only. It reads known MCP configuration files, normalizes configured server metadata, and emits one `activity` event per configured server with:

- `session_id = "mcp_inventory"`
- `tool_name = "mcp::<server_name>"`
- tags including `mcp`, `mcp_inventory`, and either `mcp_inventory_supported` or `mcp_inventory_unsupported`
- evidence field `mcp_server_inventory` with server name, transport, redacted command/package details, URL host, argument count, environment variable names, declared tool names when present, and support status

Telltale does not connect to MCP servers during scan. That keeps the batch scanner side-effect free and avoids executing arbitrary configured commands. Actual tool names are only emitted when a local config or exported inventory payload explicitly declares a `tools` array. Otherwise Telltale reports the configured MCP server as configured tooling and leaves runtime tool enumeration to later active-inspection work.

Usage attribution matches declared tools within the same client. Each configuration
path, source identity, and server name keeps its own candidate attribution, even
when names overlap. Case/whitespace variants of one server's declaration do not
multiply calls. Multiple matching configurations remain ambiguous: their usage
counts are not additive observed-call totals, and do not prove which server ran.
The usage summary counts calls, not records: `tool_call_count` and each
`call_count` count the attributed calls, and `unattributed_tool_calls` counts
the session's other tool calls, including unnamed calls and calls in records
that were quarantined or had replaced values. A native record that holds
several calls counts each of them. Only calls an adapter accounts as native
tool requests are counted: Copilot session-event requests made by a child
agent are excluded.

The supported Rust inventory functions are at the `telltale_core` root.
`collect_mcp_inventory` accepts explicit files or fixed-root paths without a
workspace walk and returns construction-sanitized observations. The discovery
functions also inspect workspace configurations and can return host-local raw
`McpServerInventory` values. Codex TOML tool declarations contribute counts to the
structured collector, but remain excluded from scan Event3 inventory and usage
inference.

## Supported Static Config Sources

| Client | Static config path | Status | Notes |
| --- | --- | --- | --- |
| Codex | `.codex/config.toml` | supported | Reads `[mcp_servers.<name>]` and `[mcp.servers.<name>]` sections with `command`, `url`, `type`/`transport`, and `args` metadata. |
| Claude Code | `.claude.json`, `.mcp.json`, workspace `.mcp.json` within depth 4 | supported | Reads `mcpServers`, `mcp_servers`, and `mcp.servers` JSON objects. |
| OpenCode | `.config/opencode/opencode.json` | supported | Reads common JSON MCP server objects when present. |
| OpenClaw | `.openclaw/config.json` | supported | Reads common JSON MCP server objects when present. |
| Qwen CLI | `.qwen/settings.json` | supported | Reads common JSON MCP server objects when present. |
| Cursor (experimental) | `.cursor/mcp.json`, workspace `.cursor/mcp.json` within depth 4 | [on opt-in](install.md#experimental-clients) | Reads the `mcpServers` JSON object. `envFile` is not opened. Has its own file, server and byte limits. |
| Google Antigravity (experimental) | `.gemini/config/mcp_config.json` | [on opt-in](install.md#experimental-clients) | Reads `mcpServers`, with `serverUrl` before `url`. Declared tools are the `enabledTools` list, or else the names under the `tools` object. A file with comments or trailing commas, which Antigravity accepts, is reported as `invalid_json_mcp_config`. Workspace `.agents/mcp_config.json` and plugin files are not read. Has its own file, server and byte limits. |
| GitHub Copilot | `~/.copilot/mcp-config.json` or `$COPILOT_HOME/mcp-config.json`; trusted workspace `.mcp.json` and `.github/mcp.json` | not inventoried | The CLI supports JSONC and workspace trust and precedence, which the static reader does not reproduce. |

Isolated Linux runs of Copilot CLI 1.0.117 loaded a local stdio echo server
from the relocated user `mcp-config.json` in both JSON and JSONC (comments and
a trailing comma). With `--trust-folder`, a workspace `.mcp.json` loaded
instead of a co-located `.github/mcp.json`; the latter loaded when alone.
All used the top-level `mcpServers` object. A bounded inventory follow-up can
begin with fixed-root and explicit-file JSONC inputs, then verify parent
directory and trust behavior before adding workspace discovery. Plugins,
per-session overrides, built-ins and OAuth remain outside that scope.

## Open Source Enumeration Reference

The open MCP ecosystem already has active enumeration tooling. The official MCP Inspector supports `tools/list`, `resources/list`, and `prompts/list` over stdio, SSE, and streamable HTTP transports. Telltale's static inventory deliberately stops before that active connection step; a future optional command can reuse the same normalized event shape for inspector-style `tools/list` output.

## Unsupported And Lossy Fields

- Env values are never emitted; Telltale only records env variable names.
- Full command lines are redacted when they look likely to carry inline secrets.
- TOML parsing is intentionally narrow for Codex MCP server sections and should be replaced with a full parser only if the dependency and lockfile impact are accepted.
- Runtime MCP tool enumeration, resources, prompts, OAuth state, and server capability negotiation are not performed by the scanner today.
