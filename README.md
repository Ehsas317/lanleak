# lanleak

**What is your laptop serving to the café Wi-Fi?**

![lanleak — what is your laptop serving to the café Wi-Fi?](https://raw.githubusercontent.com/Ehsas317/lanleak/main/docs/assets/lanleak-social.png)

Your laptop might be serving more than you think.

One command shows which TCP ports are listening, identifies the applications behind them, distinguishes localhost-only services from LAN-visible ones, checks known services for unauthenticated responses, and suggests how to restrict exposure.

Especially useful if you run Ollama, LM Studio, ComfyUI, Jupyter, Docker, databases, or local development servers.

```text
$ npx -y lanleak

# lanleak — what your laptop is serving
  ollama  *:11434       [lan-visible]   probe: unauthenticated  pid 1234
  lm studio 127.0.0.1:1234 [loopback-only] probe: unauthenticated  pid 2345
  jupyter  0.0.0.0:8888 [lan-visible]   probe: auth-required   pid 3456
  postgres 127.0.0.1:5432 [loopback-only] probe: skipped  pid 4567

  4 listeners | 2 LAN-visible | 1 LAN-visible with no auth
  loopback-only = reachable only from this machine | lan-visible = reachable by anyone on the same network
  probe states: unauthenticated = served a 2xx with no credentials; auth-required = demanded 401/403; responds = answered, auth not established; unknown = no HTTP response; skipped = no safe probe
  fix: ollama — set OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...)
  fix: jupyter — jupyter lab --ip=127.0.0.1 --no-browser
```

### What lanleak did and did not establish

lanleak never rounds "we did not check" down to "safe". Every row carries one
explicit probe state:

| State | What lanleak established |
|---|---|
| `unauthenticated` | the service served a 2xx request with **no credentials** — the request went through |
| `auth-required` | the service asked for credentials (401/403) |
| `responds` | the service answered, but authentication was not established (redirect, 404, 5xx, ...) |
| `unknown` | no HTTP response (connection refused, TLS-only service, or timeout) |
| `skipped` | no safe probe was available for this service — lanleak did **not** check it |

A `skipped`, `unknown`, or `responds` probe is never counted as an exposure,
and never as a clean bill of health either. `--strict` fails only on a
**proven** exposure: a LAN-visible listener in state `unauthenticated`.

Remediation is service-specific. `fix:` lines name the service and the command
to run; `note:` lines flag services whose LAN visibility is their intended
function (macOS Continuity, AirPlay) — binding those to loopback would break
features you probably want. Unknown services get conditional advice
("bind to 127.0.0.1 if LAN access is not intentional") instead of a blind
command.

Illustrative output. Listener counts, process names, PIDs, and probe results depend on your machine.

lanleak is a local, read-only audit tool. It does not remotely scan your network, exploit services, change firewall settings, or modify your applications.

LAN-visible means bound beyond loopback. It does not prove that every device on your network can reach the service.

## Install

Requires Node.js 20 or later.

No build step. No npm dependencies.

Run without installing:

```bash
npx -y lanleak
```

Install globally:

```bash
npm install -g lanleak
lanleak
```

Run from source:

```bash
git clone https://github.com/Ehsas317/lanleak.git
cd lanleak
node bin/lanleak.js
```

Check the installed version:

```bash
lanleak --version
```

## Quick start

```bash
# Human-readable audit
lanleak

# Machine-readable JSON
lanleak --json

# Exit with status 1 if a LAN-visible service answers without authentication
lanleak --strict

# Watch for newly appearing LAN-visible listeners
lanleak watch

# Generate a counts-only SVG
lanleak card

# Export SARIF 2.1.0
lanleak --sarif

# Export Prometheus metrics
lanleak --prometheus

# Exit 1 if LAN-visible listeners fall outside the allow policy
lanleak --policy policy.txt

# Opt-in diagnostic: does a service trust any Host header? (not a vuln verdict)
lanleak --check-host-header

# Run the Linux kernel self-test
lanleak selftest

# Start the MCP server for AI agents
lanleak mcp
```

Run `lanleak --help` for the command reference.

## What lanleak checks

### 1. Listening TCP ports

It collects listening TCP sockets from your own machine.

| Platform | Collection mechanism                 |
| -------- | ------------------------------------ |
| macOS    | `lsof -nP -iTCP -sTCP:LISTEN`        |
| Linux    | `ss -Htlnpe`                         |
| Windows  | `Get-NetTCPConnection -State Listen` |

It extracts the available process information, PID, bind address, and port.

The audit is TCP-only.

### 2. Loopback-only vs LAN-visible

Every listener receives a classification.

| Classification  | Meaning                                                                  |
| --------------- | ------------------------------------------------------------------------ |
| `loopback-only` | Bound to localhost or a loopback address                                 |
| `lan-visible`   | Bound beyond loopback, including wildcard and specific network addresses |
| `unknown`       | Address or port could not be classified                                  |

Examples:

```text
127.0.0.1:11434   loopback-only
127.0.0.2:8080    loopback-only
[::1]:3000        loopback-only
0.0.0.0:11434     lan-visible
*:8080            lan-visible
192.168.1.20:3000 lan-visible
```

A LAN-visible listener is a potential exposure, not proof of external reachability.

### 3. Application fingerprinting

lanleak identifies applications using known ports first, followed by process-command matching.

Recognized services include:

| Application | Port          | Probe path      |
| ----------- | ------------- | --------------- |
| Ollama      | 11434         | `/api/tags`     |
| LM Studio   | 1234          | `/v1/models`    |
| ComfyUI     | 8188          | `/system_stats` |
| Jupyter     | 8888          | `/api/status`   |
| Docker      | 2375          | `/version`      |
| Redis       | 6379          | Not probed      |
| PostgreSQL  | 5432          | Not probed      |
| MySQL       | 3306          | Not probed      |
| llama.cpp   | Command match | `/health`       |
| Open WebUI  | Command match | `/`             |

Additional command-name matches include MCP processes, Vite, and Next.js.

When Docker is available, lanleak also attempts to associate listening ports with container names using:

```bash
docker ps --format "{{.Names}}|{{.Ports}}"
```

Docker enrichment is best-effort. If Docker is unavailable, the audit continues without it. Interface attribution (which interface a specific bind address belongs to, via `ifconfig`/`ip addr`) is likewise best-effort on macOS/Linux.

On Windows, the listener collector supplies PIDs rather than process names, so known-port fingerprinting does more of the work.

### 4. Authentication checks

For recognized services with configured probe paths, lanleak makes an unauthenticated HTTP GET request to:

```text
127.0.0.1:<port>
```

The probe:

- Uses loopback only.
- Has a 1.2-second timeout per attempt.
- Does not follow redirects.
- Does not download response bodies.
- Retries over HTTPS if the HTTP attempt fails.

Probe results:

| Result            | Meaning                                                                                             |
| ----------------- | --------------------------------------------------------------------------------------------------- |
| `unauthenticated` | Service returned a 2xx **JSON** response without credentials — the request went through                |
| `auth-required`   | Service asked for credentials (401/403)                                                               |
| `responds`        | Service answered, but authentication was not established (redirect, non-JSON 200, 404, 5xx, ...)      |
| `unknown`         | No HTTP response (connection refused, TLS-only service, or timeout)                                  |
| `skipped`         | No safe probe path is configured for the service — lanleak did **not** check it                        |

A 2xx response that is *not* JSON (a login page, a web UI) is reported as
`responds`, not `unauthenticated`: lanleak will not call a service
unauthenticated because it answered an HTML page.

An `unauthenticated` result is evidence that the tested endpoint served data
without authentication through loopback.

It is not a complete security assessment. An `auth-required` endpoint does not
prove that every endpoint is protected, and a `responds`, `unknown`, or
`skipped` probe does not prove that a service is safe — those states mean
lanleak did not establish it.

### 5. Suggested fixes

For LAN-visible listeners, lanleak prints a suggested restriction.

Examples:

| Service        | Suggested direction                               |
| -------------- | ------------------------------------------------- |
| Ollama         | Set `OLLAMA_HOST=127.0.0.1`                       |
| LM Studio      | Set the server host to `127.0.0.1`                |
| ComfyUI        | Remove `--listen`                                 |
| Jupyter        | Use `--ip=127.0.0.1`                              |
| Docker         | Bind published host ports to `127.0.0.1`          |
| llama.cpp      | Use `--host 127.0.0.1`                            |
| Vite / Next.js | Remove `--host 0.0.0.0` or use `--host 127.0.0.1` |

Ollama listeners also carry a service check (`ollama-noauth`: pass/fail/unknown with evidence and limitations, from the same loopback probe).

These are suggestions, not automatic fixes. lanleak never changes your application configuration.

## Built for AI coding agents

lanleak is not just a command-line report.

It includes three integration points for agent workflows:

- **MCP server:** lets an agent request a live audit or kernel self-test.
- **PostToolUse hook:** checks for newly introduced LAN-visible listeners after shell commands.
- **AGENTS.md:** provides repository-level guidance to agents that read this convention.

### 1. MCP server

Start lanleak as an MCP stdio server:

```bash
npx -y lanleak mcp
```

It exposes two tools:

| Tool               | Purpose                                              |
| ------------------ | ---------------------------------------------------- |
| `lanleak_audit`    | Audit listening TCP ports and return structured JSON |
| `lanleak_selftest` | Run the Linux kernel self-test                       |

`lanleak_audit` returns the same JSON report structure as `--json`, including listener details, classifications, probe results, counts, and firewall state.

`lanleak_selftest` returns structured information about applicability and the test verdict.

The server uses newline-delimited JSON-RPC over stdin/stdout. Standard output is reserved for protocol messages.

Claude Code — add to `.mcp.json`:

```json
{
  "mcpServers": {
    "lanleak": {
      "command": "npx",
      "args": ["-y", "lanleak", "mcp"]
    }
  }
}
```

OpenCode — add to `opencode.json`:

```json
{
  "mcp": {
    "lanleak": {
      "type": "local",
      "command": ["npx", "-y", "lanleak", "mcp"]
    }
  }
}
```

Cursor — add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "lanleak": {
      "command": "npx",
      "args": ["-y", "lanleak", "mcp"]
    }
  }
}
```

VS Code / GitHub Copilot — add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "lanleak": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "lanleak", "mcp"]
    }
  }
}
```

For local development, replace the `npx` command with `node` and the arguments with the absolute path to `bin/lanleak.js` followed by `mcp`.

### 2. PostToolUse hook

MCP gives an agent the ability to request an audit.

The PostToolUse hook adds a different capability: automatically checking for new LAN-visible listeners after shell-tool calls.

Location:

```text
hooks/lanleak-posttooluse.js
```

The hook:

- Reads the agent's PostToolUse input.
- Identifies shell-related tool calls.
- Audits the current listening ports.
- Compares the results against the previous baseline.
- Emits a block-decision JSON message if a new LAN-visible listener appears.

Example decision:

```json
{
  "decision": "block",
  "reason": "lanleak: this tool call opened 1 new LAN-visible listener(s): ollama 0.0.0.0:11434 (probe: unauthenticated) — fix: set OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...). Bind to 127.0.0.1 instead of a LAN address, or add authentication."
}
```

The example is illustrative; the actual reason is generated from the detected listeners.

Claude Code configuration — add to `.claude/settings.json`:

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

Hook behavior and limitations:

- The first run establishes a baseline. It does not report all pre-existing listeners as new.
- Subsequent shell calls compare against the previous baseline.
- Non-shell tools are skipped without refreshing the baseline.
- Unknown or unrecognized tool names are audited anyway.
- The hook recognizes common shell tool names such as Bash, shell, exec, run_command, cmd, PowerShell, and terminal.
- The baseline is refreshed on each applicable run.
- It cannot establish with certainty which specific command created a listener.
- Failures are swallowed and the hook exits successfully rather than breaking the agent workflow.

Default state location:

```text
~/.cache/lanleak/hook-baseline.json
```

Override it with:

```bash
export LANLEAK_HOOK_STATE=/path/to/hook-baseline.json
```

### 3. AGENTS.md

The repository includes an `AGENTS.md` file.

Agents that automatically read repository-level `AGENTS.md` instructions can pick up lanleak guidance without requiring a separate MCP tool call.

This is useful for coding workflows where agents start local development servers, launch AI models, or create Docker port mappings.

More agent configurations — additional setup examples for Claude Code, OpenCode, Cursor, VS Code, and other MCP clients are available in [docs/agents.md](docs/agents.md).

## Command reference

| Command                   | Description                                                    |
| ------------------------- | -------------------------------------------------------------- |
| `lanleak`                 | Run the audit and print a text report                          |
| `lanleak --json`          | Print JSON                                                     |
| `lanleak -j`              | JSON shorthand                                                 |
| `lanleak --sarif`         | Print SARIF 2.1.0                                              |
| `lanleak --prometheus`    | Print Prometheus exposition metrics                            |
| `lanleak --strict`        | Exit 1 if a LAN-visible service answers without authentication |
| `lanleak card`            | Print a counts-only SVG                                        |
| `lanleak watch`           | Watch for new LAN-visible listeners                            |
| `lanleak selftest`        | Run the Linux-only kernel self-test                            |
| `lanleak mcp`             | Start the MCP stdio server                                     |
| `lanleak --ignore <file>` | Exclude matching listeners from CLI reports                    |
| `lanleak snapshot [file]` | Save a JSON snapshot, or print it to stdout                    |
| `lanleak diff <file>`     | Compare the current audit with a saved snapshot                |
| `lanleak --help`          | Print usage information                                        |
| `lanleak --version`       | Print the version                                              |

Options can be combined where supported. For example:

```bash
lanleak diff before.json --json
lanleak diff before.json --strict
lanleak --ignore ignored.txt --json
```

`--strict` sets the process exit code to 1 when the current audit contains a LAN-visible listener in probe state `unauthenticated` — a proven no-auth exposure. Unchecked services (`skipped`, `unknown`) never fail the gate.

For diff, `--strict` sets exit code 1 when at least one newly added listener is in probe state `unauthenticated`.

## JSON output

Generate a machine-readable report:

```bash
lanleak --json > audit.json
```

The output contains:

- `version`
- `firewall`
- `listeners`
- `counts`

Each listener includes:

- `app`
- `address`
- `port`
- `pid`
- `command`
- `classification`
- `probe`
- `container`, when Docker enrichment provides one

The counts include:

- `total`
- `lanVisible`
- `noAuth`

Example structure:

```json
{
  "version": "0.16.0",
  "firewall": "unknown",
  "legend": {
    "classification": {
      "loopback-only": "reachable only from this machine",
      "lan-visible": "reachable by anyone on the same network"
    },
    "probe": {
      "unauthenticated": "served a 2xx request with no credentials — the request went through",
      "auth-required": "asked for credentials (401/403)",
      "responds": "answered the request, but authentication was not established (redirect, 404, 5xx, ...)",
      "unknown": "no HTTP response (connection refused, TLS-only service, or timeout)",
      "skipped": "no safe probe was attempted — this service was not checked"
    }
  },
  "listeners": [
    {
      "app": "ollama",
      "address": "0.0.0.0",
      "port": 11434,
      "pid": "1234",
      "command": "ollama",
      "classification": "lan-visible",
      "probe": "unauthenticated",
      "remediation": {
        "kind": "fix",
        "text": "set OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...)"
      }
    }
  ],
  "counts": {
    "total": 1,
    "lanVisible": 1,
    "noAuth": 1
  }
}
```

Illustrative structure only. Actual values come from the local audit.

## SARIF output

Generate SARIF 2.1.0:

```bash
lanleak --sarif > lanleak.sarif
```

LAN-visible listeners are reported using two rules:

| Rule      | Meaning                                                                          | Severity |
| --------- | -------------------------------------------------------------------------------- | -------- |
| `LAN-001` | LAN-visible service answered without authentication                              | Error    |
| `LAN-002` | Service is LAN-visible but did not answer the unauthenticated probe successfully | Warning  |

The output includes application information, address, port, PID, command, classification, probe result, and firewall state.

The SARIF output can be used in compatible code-scanning workflows.

## Prometheus metrics

Generate Prometheus exposition output:

```bash
lanleak --prometheus > metrics.prom
```

The output includes:

| Metric                     | Description                                           |
| -------------------------- | ----------------------------------------------------- |
| `lanleak_listeners_total`  | Listening TCP ports by classification                 |
| `lanleak_noauth_exposures` | LAN-visible services answering without authentication |
| `lanleak_firewall_on`      | macOS application firewall state, when known          |
| `lanleak_listener_info`    | Individual listener information                       |

The firewall metric is omitted when the state is unknown.

The output is metrics exposition text, not a continuously running Prometheus exporter.

## Watch mode

Monitor for newly appearing LAN-visible listeners:

```bash
lanleak watch
```

Watch mode:

- Performs an initial audit.
- Establishes a baseline.
- Re-audits every five seconds.
- Reports newly appearing LAN-visible listeners.
- Prints a suggested fix for each new finding.

Example:

```text
# lanleak watch — baseline: 12 listeners, 2 LAN-visible. Watching every 5s for new LAN-visible listeners. Ctrl+C to stop.

NEW EXPOSURE: ollama 0.0.0.0:11434 [lan-visible] probe: unauthenticated — fix: set OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...)
```

Stop with:

```text
Ctrl+C
```

Watch mode reports new LAN-visible listeners relative to its previous audit. It does not continuously re-report every existing exposure.

## Ignore lists

Use an ignore file to exclude known listeners from CLI output.

```bash
lanleak --ignore ignored.txt
```

Example `ignored.txt`:

```text
# Ignore an application
ollama

# Ignore an application on one port
jupyter:8888

# Ignore any application on a specific port
:5432

# Ignore an application matching a name and any port
docker:*
```

Supported patterns:

| Pattern     | Meaning                                          |
| ----------- | ------------------------------------------------ |
| `app`       | Match an application, command, or container name |
| `app:port`  | Match a name and specific port                   |
| `app:*`     | Match a name on any port                         |
| `:port`     | Match any listener on a specific port            |
| `# comment` | Comment                                          |
| Blank line  | Ignored                                          |

Matching is case-insensitive and uses substring matching for names.

The ignore list applies to CLI output:

- Text
- JSON
- SARIF
- Prometheus
- SVG card
- Watch mode

It does not filter the MCP audit or agent hook. Those integrations report the full unfiltered listener list.

## Snapshots and diffs

Capture the current audit:

```bash
lanleak snapshot before.json
```

This saves a JSON snapshot.

Without a filename, the snapshot is printed to stdout:

```bash
lanleak snapshot
```

Compare against a previous snapshot:

```bash
lanleak diff before.json
```

Get JSON output:

```bash
lanleak diff before.json --json
```

Example text structure:

```text
# lanleak diff — vs snapshot
  ADDED (1):
    + ollama 0.0.0.0:11434 [lan-visible] probe: unauthenticated pid 1234 — fix: ...

  REMOVED (0):
    (none)

  CHANGED (0):
    (none)

  +1 added | -0 removed | ~0 changed
```

Diffing compares LAN-visible listeners using `app:port` as the identity.

It reports:

- added
- removed
- changed

A change is reported when the probe result or classification changes.

Loopback-only listener churn is ignored.

## SVG share card

Generate a shareable summary:

```bash
lanleak card > lanleak.svg
```

The SVG contains three counts:

- Total listeners
- LAN-visible listeners
- LAN-visible listeners answering without authentication

It deliberately excludes:

- Port numbers
- IP addresses
- PIDs
- Application names

The card is designed to share aggregate audit counts without publishing individual listener details.

## Linux kernel self-test

Run:

```bash
lanleak selftest
```

This tests whether the Linux kernel permits a particular two-bind behavior associated with CVE-2026-143532.

The test:

1. Creates a dummy wildcard listener on `0.0.0.0`.
2. Selects an ephemeral port.
3. Starts a child process running as the same user.
4. Attempts to bind `127.0.0.1` over that listener.
5. Attempts a loopback connection.
6. Determines which socket receives the connection.

The test only touches its own dummy listener. It does not attempt to take over another application's port.

Possible verdicts:

| Verdict           | Meaning                                                                          |
| ----------------- | -------------------------------------------------------------------------------- |
| `hijackable`      | The child process received the loopback connection                               |
| `not-exploitable` | The second bind was refused, or traffic continued reaching the original listener |
| `inconclusive`    | The test could not establish a reliable result                                   |

On macOS and Windows, the command reports not applicable.

Important interpretation: Node listeners use `SO_REUSEADDR`. Consequently, this test evaluates loopback-delivery takeover by a same-user process under the tested conditions.

A `hijackable` result is not a complete protocol-level exploit demonstration. Update affected kernels rather than treating this test as a substitute for patching.

## Firewall information

On macOS, lanleak attempts to read the application firewall state.

It checks:

```bash
/usr/libexec/socketfilterfw --getglobalstate
```

If that does not provide an interpretable result, it attempts:

```bash
system_profiler SPFirewallDataType
```

Possible values:

```text
on
off
unknown
```

The firewall state is best-effort and macOS-only.

Linux firewall configurations such as `ufw` and `nftables` are not inspected.

On Windows, firewall state is not reported.

The state is cached for the lifetime of the process. In watch mode, a firewall change is not picked up until lanleak is restarted.

## Honest limitations

lanleak is intentionally narrow. Understanding what it does not establish is as important as understanding what it reports.

- **Read-only:** It inspects local listening sockets and performs local probes. It does not reconfigure services, change firewall rules, or automatically fix exposure.
- **No remote scanning:** It does not scan other devices, the internet, or your LAN.
- **Loopback-only probes:** Authentication checks target `127.0.0.1` on the detected port. They do not test connectivity from another device.
- **Not a complete authentication audit:** Only configured endpoints are probed. A successful response does not establish that every endpoint is unauthenticated.
- **LAN-visible is a bind classification:** A wildcard or specific non-loopback bind is classified as LAN-visible. Actual network reachability can depend on firewall rules, routing, interfaces, and other controls.
- **Best-effort fingerprinting:** Known ports and command names identify common applications, but an unfamiliar process may remain unknown or be identified only by its process name.
- **Windows live verification pending:** The Windows `Get-NetTCPConnection` parser is covered by captured-output fixtures, but has not yet been live-verified on a Windows machine.
- **macOS firewall only:** Firewall information is best-effort and does not cover Linux or Windows firewall configurations.
- **Linux self-test only:** The kernel self-test is not applicable on macOS or Windows.
- **Agent hook attribution:** The hook compares successive snapshots. It cannot prove which command created a new listener.
- **Ignore-list scope:** Ignore patterns filter CLI reports, not MCP or hook results.
- **Baseline policy gate:** `--policy <file>` (same pattern grammar as `--ignore`, interpreted as _allow_ rules) — any LAN-visible listener not matching an allow pattern is a violation and exits 1 in text/JSON output. An empty policy tolerates no LAN exposure.
- **Host-header check is opt-in and diagnostic:** `--check-host-header` only compares responses; `accepted` means the service answered a foreign Host like its own — proxies and virtual hosts may do this legitimately. It is not a DNS-rebinding vulnerability verdict.
- **No telemetry:** No accounts, analytics, telemetry, or uploads.

The tool makes no network requests beyond its own loopback probes and the Linux self-test's own dummy listener.

## Development and tests

Clone the repository:

```bash
git clone https://github.com/Ehsas317/lanleak.git
cd lanleak
```

Run the CLI:

```bash
node bin/lanleak.js
```

Run the tests:

```bash
npm test
```

The test suite uses Node's built-in test runner.

It includes:

- Captured macOS `lsof` output fixtures.
- Captured Linux `ss` output fixtures.
- Captured Windows `Get-NetTCPConnection` output fixtures.
- Parser and classification tests.
- Fingerprinting and Docker enrichment tests.
- Loopback probe tests.
- Firewall-state parsing tests.
- MCP protocol tests.
- Agent hook behavior tests.
- Kernel self-test verdict tests using injected probe results.
- A seeded fuzz/chaos suite that exercises parsers with malformed input and tests listener churn during audits.

The tests do not require scanning external machines or performing live network discovery.

## Project structure

```text
lanleak/
├── bin/
│   └── lanleak.js
├── src/
│   └── lanleak.js
├── hooks/
│   └── lanleak-posttooluse.js
├── docs/
│   └── agents.md
├── tests/
│   ├── fixtures/
│   ├── chaos.test.js
│   └── lanleak.test.js
├── AGENTS.md
├── LICENSE
├── SECURITY.md
├── package.json
├── package-lock.json
└── README.md
```

## Requirements

- Node.js 20+
- macOS, Linux, or Windows
- Platform-specific listener collection utilities:
  - macOS: `lsof`
  - Linux: `ss`
  - Windows: PowerShell and `Get-NetTCPConnection`

Docker enrichment is optional and requires an available Docker CLI/daemon.

There are no npm runtime dependencies.

## License

MIT. See [LICENSE](LICENSE).

## Security

For security-related reports, see [SECURITY.md](SECURITY.md).

Know what your laptop is serving before you connect it to the café Wi-Fi.
