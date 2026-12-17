# lanleak — instructions for coding agents

lanleak tells you what this machine is serving on the network: every listening
TCP port, which app opened it, whether it is visible on the LAN, whether it
answers with no password, and the one-line fix for each finding.

## When to run it

- After you start any dev server (`vite`, `next`, `jupyter`, `comfyui`,
  `ollama serve`, an MCP HTTP server, ...), especially if the command used
  `--host`, `--listen`, `--ip`, or `0.0.0.0`.
- Before binding anything beyond loopback, and before deploy/push advice.
- Whenever the user asks "what's exposed?", "is this safe on café Wi-Fi?",
  or "did that open a port?".

## How (pick the first you have)

1. **MCP tool** `lanleak_audit` (and `lanleak_selftest` on Linux) — see
   `docs/agents.md` for per-client setup. Structured JSON, no shell needed.
2. **CLI**: `npx -y lanleak --json` (or `node bin/lanleak.js --json` from a
   checkout). `--strict` exits 1 while any LAN-visible service answers with
   no auth — use it as a CI/agent gate.
3. **Hook**: `hooks/lanleak-posttooluse.js` warns automatically after shell
   tool calls that open new LAN-visible listeners.

## Reading the results

- `classification: "loopback-only"` — safe default; only this machine.
- `classification: "lan-visible"` — reachable by anyone on the same network.
- `probe: "unauthenticated"` + LAN-visible = **answers with no authentication**: fix now.
- `probe: "auth-required"` = the service demanded credentials (401/403).
- `probe: "responds"` / `"unknown"` / `"skipped"` = lanleak did **not** establish
  exposure *or* safety. Never read these as a clean result; say "not checked".
  The printed `fix:` line is the remediation; apply its spirit (bind
  `127.0.0.1`, drop `--host`/`--listen`, `docker -p 127.0.0.1:h:c`).
- `counts.noAuth` counts only LAN-visible no-auth services; loopback
  services answering locally are normal and not counted there.
- Re-run after fixing. Done when no LAN-visible row has `probe: "unauthenticated"`
  (or the user has accepted the exposure explicitly).

## Rules

- lanleak is read-only: it probes loopback only, never scans other hosts,
  never changes configs. Fixes are _printed_, not applied — apply them
  yourself only when the task asks for it.
- Known-safe system listeners (macOS `rapportd`, AirPlay, ...) can be
  hidden from CLI output with `--ignore <file>`; via MCP/hook you always
  see the full unfiltered list — filter mentally, don't panic over Apple
  daemons.
- Never suggest exposing a service to `0.0.0.0` without authentication to
  "make it work". Bind loopback and tunnel/proxy deliberately instead.
