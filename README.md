# lanleak

**What is your laptop serving to the café Wi-Fi?**

Your laptop is serving more than you think. One command shows every port your AI stack opened to the café Wi-Fi, which ones need no password, and the fix.

lanleak shows which services are listening on your laptop, identifies the applications behind them, and distinguishes loopback-only services from services bound to network interfaces. It also probes detected services through loopback to check whether they respond without authentication, then suggests a practical restriction. It does not remotely scan other devices, exploit services, or prove that a LAN-visible service is accessible from every device on the network — LAN-visible means bound beyond loopback, not guaranteed reachable from everywhere.

```
# lanleak — what your laptop is serving
  ollama  *:11434  [lan-visible]  probe: ok  pid 1234
  ...
  20 listeners | 7 LAN-visible | 1 LAN-visible with no auth
  fix: OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...)
```

`ss` and `lsof` show raw sockets. They don't tell you which ones matter, which services answer with no password, or how to fix them. lanleak does — for your own machine, locally, in one command.

## Usage

```
node bin/lanleak.js            # audit (text report)
node bin/lanleak.js --json     # audit (JSON)
node bin/lanleak.js --sarif    # SARIF 2.1.0 for code-scanning upload (GitHub etc.)
node bin/lanleak.js --strict   # exit 1 if any LAN-visible service answers with no auth
node bin/lanleak.js card       # counts-only SVG share card (safe to post)
node bin/lanleak.js watch      # watch for new LAN-visible listeners (Ctrl+C to stop)
node bin/lanleak.js selftest   # Linux: is CVE-2026-143532 exploitable here? (own-socket probe)
node bin/lanleak.js mcp          # MCP stdio server for agents (tools: lanleak_audit, lanleak_selftest)
node bin/lanleak.js --ignore <file>  hide listeners matching ignore-file patterns
node bin/lanleak.js snapshot [file]  save a JSON snapshot (stdout if no file)
node bin/lanleak.js diff <file>      compare current audit vs a saved snapshot
node bin/lanleak.js --prometheus     Prometheus exposition metrics (scrape into Grafana/alerting)
```

Requires Node ≥ 20 (no build step, no dependencies).

## How it works

1. **Collect** — parses `lsof -nP -iTCP -sTCP:LISTEN` on macOS, `ss -Htlnpe` on Linux, and `Get-NetTCPConnection` on Windows. Each row gives the program/PID, bind address, and port. On macOS it also reads the application-firewall global state (`socketfilterfw --getglobalstate` when present, falling back to `system_profiler SPFirewallDataType`) and reports it in text/JSON/SARIF output; when neither source can be interpreted it reports `unknown` instead of guessing.
2. **Classify** — `127.*` / `::1` / `localhost` → `loopback-only`; `0.0.0.0` / `*` / `::` / any specific LAN address → `lan-visible`.
3. **Fingerprint** — port table first (Ollama `:11434`, LM Studio `:1234`, ComfyUI `:8188`, Jupyter `:8888`, Docker `:2375`, …), then command-name matching, then Docker container names from `docker ps` when the Docker CLI/daemon is present (best-effort, silently skipped otherwise; also matchable by `--ignore`). On Windows the port table does the heavy lifting, since `Get-NetTCPConnection` reports PIDs rather than process names.
4. **Probe (loopback only)** — for known services, one unauthenticated GET to `127.0.0.1:<port>` (1.2 s timeout, redirects never followed; HTTPS retried once if plain HTTP is refused). `ok` means a 2xx answer with no password; `protected` means a redirect, 401, or 403; anything else is reported as-is (`refused`/`timeout`/`error`), never guessed.
5. **Fix** — one line per LAN-visible finding (e.g. `OLLAMA_HOST=127.0.0.1`, drop `--host`, bind Docker ports to `127.0.0.1`).
6. **Card** — `card` renders a counts-only SVG (listeners / LAN-visible / no-auth). No ports, addresses, PIDs, or app names ever appear in the card, so it is safe to share.

## MCP (agents)

`node bin/lanleak.js mcp` runs a zero-dependency stdio MCP server exposing two tools: `lanleak_audit` (same JSON shape as `--json`) and `lanleak_selftest` (the CVE-2026-143532 kernel verdict as structured JSON). Configure it in your MCP client, for example:

```json
{
  "mcpServers": {
    "lanleak": { "command": "npx", "args": ["-y", "lanleak", "mcp"] }
  }
}
```

The server speaks newline-delimited JSON-RPC (`initialize`, `tools/list`, `tools/call`) and never writes anything to stdout except protocol messages.

## For agents

Coding agents open most of these ports now, so lanleak is built agent-first: an MCP server (`lanleak mcp`, tools `lanleak_audit` + `lanleak_selftest`), a PostToolUse hook (`hooks/lanleak-posttooluse.js`) that blocks with a fix hint when a shell command opens a new LAN-visible port, and an `AGENTS.md` at the repo root that any AGENTS.md-aware agent (OpenCode, Codex, Cursor, Copilot) picks up automatically. Per-runtime setup snippets (Claude Code, OpenCode, Cursor, VS Code) are in [docs/agents.md](docs/agents.md).

## Agent hook (Claude Code / OpenCode)

`hooks/lanleak-posttooluse.js` is a PostToolUse script: after a shell tool call it re-audits listening ports and, if that call opened a new LAN-visible listener, returns a block decision telling the agent to bind loopback or add authentication. It keeps a baseline snapshot between runs (`~/.cache/lanleak/hook-baseline.json`, override with `LANLEAK_HOOK_STATE`), always exits 0, and never breaks the agent workflow.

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

## Kernel self-test (Linux)

`node bin/lanleak.js selftest` asks: is CVE-2026-143532 (unprivileged local process taking over a `0.0.0.0` port via a two-bind sequence) exploitable on this kernel? It opens its own dummy `0.0.0.0` listener on an ephemeral port and, from a child process running as the same user, tries to bind `127.0.0.1` over it and receive a loopback connection. No other port is ever touched. On macOS and Windows it reports `not applicable`. Node listeners always carry `SO_REUSEADDR`, so the verdict covers loopback-delivery takeover by a same-user process (the sandboxed-agent scenario), not a full protocol-level exploit proof — see the honest-limits note below.

## What it does NOT do (honest limits)

- The kernel self-test is Linux-only and probes only lanleak's own dummy listener; off Linux it reports `not applicable`. Its `hijackable` verdict means a same-user process took over loopback delivery to a wildcard listener (Node listeners always carry `SO_REUSEADDR`) — patch/update the kernel for the full fix.
- Firewall state is macOS-only and best-effort: `socketfilterfw` state (nonzero = on) with a `system_profiler` fallback (an explicit Mode/State line); anything unrecognized — including a machine with neither source — reads as `unknown`. Linux firewall (ufw/nft) state is not reported.
- The agent hook compares against its own last baseline, so it warns about _new_ LAN-visible listeners after shell calls; it cannot attribute a port to a specific command with certainty, and the first run only sets the baseline.
- Windows parsing (`Get-NetTCPConnection`) is fixture-tested but has not been live-verified on a Windows machine yet.
- Probes are best-effort: timing/connection failures are reported as `refused`/`timeout`/`error`, not as "safe".
- It never scans other hosts or the internet, never bypasses authentication, and makes no network requests except to your own loopback (and, in `selftest` on Linux, to its own dummy listener).
- The ignore list (`--ignore <file>`, patterns `app`, `app:port`, `:port`, `#` comments) applies to CLI output (text/JSON/SARIF/card/watch); the MCP tool and agent hook always report the full unfiltered list.
- `snapshot`/`diff` compare LAN-visible exposures against a saved `--json` snapshot (added / removed / changed by app:port); loopback churn is ignored.
- No accounts, no telemetry, no uploads.

## Tests

```
npm test
```

Fixture-based, deterministic, no live network probes (probe behavior is tested against a local loopback server; macOS, Linux, and Windows listener formats are all covered by captured-output fixtures; the kernel verdict logic is unit-tested with injected probe results). A seeded fuzz/chaos suite (`tests/chaos.test.js`) additionally mutates every parser with garbage input and churns real listeners mid-audit, asserting the tool never throws.

## License

MIT
