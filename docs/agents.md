# lanleak for agents — setup per runtime

lanleak ships three agent integrations: an MCP stdio server
(`node bin/lanleak.js mcp`, tools `lanleak_audit` + `lanleak_selftest`), a
PostToolUse hook (`hooks/lanleak-posttooluse.js`), and `AGENTS.md` at the
repo root, which any AGENTS.md-aware agent picks up automatically. From a
published install, replace `node /path/to/lanleak/bin/lanleak.js` with
`npx -y lanleak` everywhere below.

## Claude Code

MCP (`.mcp.json` or `claude mcp add`):

```json
{
  "mcpServers": {
    "lanleak": {
      "command": "node",
      "args": ["/path/to/lanleak/bin/lanleak.js", "mcp"]
    }
  }
}
```

Hook (`.claude/settings.json`) — warns after Bash calls that open new
LAN-visible ports:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "node /path/to/lanleak/hooks/lanleak-posttooluse.js"
          }
        ]
      }
    ]
  }
}
```

## OpenCode

`opencode.json`:

```json
{
  "mcp": {
    "lanleak": {
      "type": "local",
      "command": ["node", "/path/to/lanleak/bin/lanleak.js", "mcp"]
    }
  }
}
```

OpenCode also reads the repo-root `AGENTS.md` automatically. For parity
with the PostToolUse hook, call the `lanleak_audit` MCP tool after starting
servers (or re-check with the CLI in a `tool.execute.after` plugin you
control — the hook script's baseline logic is plain Node you can reuse).

## Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "lanleak": {
      "command": "node",
      "args": ["/path/to/lanleak/bin/lanleak.js", "mcp"]
    }
  }
}
```

## VS Code (Copilot)

`.vscode/mcp.json`:

```json
{
  "servers": {
    "lanleak": {
      "type": "stdio",
      "command": "node",
      "args": ["/path/to/lanleak/bin/lanleak.js", "mcp"]
    }
  }
}
```

## Any other MCP client / shell agent

```bash
node /path/to/lanleak/bin/lanleak.js mcp        # stdio MCP server
node /path/to/lanleak/bin/lanleak.js --json     # one-shot audit as JSON
node /path/to/lanleak/bin/lanleak.js --strict   # exit 1 if anything LAN-visible answers with no auth
```

Notes for integrators:

- Protocol is newline-delimited JSON-RPC over stdio; stdout carries
  protocol messages only (logs, if any, go to stderr).
- The hook accepts Claude Code-style PostToolUse payloads
  (`{"tool_name": "Bash", ...}` on stdin) and recognizes common shell tool
  names across runtimes (`Bash`, `shell`, `exec`, `run_command`, `cmd`,
  `powershell`, `terminal`, ...). Unknown tool names audit anyway.
- Hook state (baseline snapshot) lives at
  `~/.cache/lanleak/hook-baseline.json`; override with `LANLEAK_HOOK_STATE`.
