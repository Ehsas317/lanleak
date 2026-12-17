# Changelog

All notable changes to lanleak are recorded here, following
[Keep a Changelog](https://keepachangelog.com/) headings. Versions follow
the scheme in [VERSIONING.md](VERSIONING.md).

Git history begins at 0.3.0 — versions 0.1.x–0.2.x were built before the
repository existed and survive only as npm-registry history.

## [0.21.1] - 2026-12-18

### Fixed

- **A 2xx response that is not JSON is no longer reported as an exposure.**
  A service answering with a login page or web UI (HTTP 200 + `text/html`)
  was counted as a credential-free exposure, could fail `--strict`, and
  inflated `counts.noAuth`. Only a 2xx **JSON** response is now
  `unauthenticated`; anything else is `responds`, with the reason recorded in
  `probeReason`.
- The agent hook no longer appends "Bind to 127.0.0.1 instead of a LAN
  address" to services whose LAN visibility is by design (rapportd, AirPlay);
  it says no action is needed instead.
- `watch` labels a new LAN-visible listener that lanleak could not check as
  `NEW LAN LISTENER`; only a credential-free answer is `NEW EXPOSURE`.
- By-design macOS services are matched on the **process name**, so a user's
  own `airplay-demo/server.py` is no longer mistaken for Apple's AirPlay.
- Agent-tooling advice (OpenCode, Claude) now takes precedence over the
  generic Node advice, so `node .../opencode/...` gets conditional advice
  instead of a blanket "drop --host".
- The legend no longer claims a LAN-visible service is reachable by "anyone
  on the same network": a bind address says nothing about firewalls, VLANs,
  or client isolation. The classification legend now also defines `unknown`,
  which `classify()` can emit.
- README probe table and SECURITY.md use the current vocabulary.

### Changed (internal API)

- `probeService()` now returns `{ state, reason }` instead of a bare state
  string, so the reason can travel with the state into JSON, SARIF, and text
  output.

## [0.21.0] - 2026-12-18

### Changed (breaking output detail)

- **Probe states are now explicit.** `probe` values changed:
  `ok` → `unauthenticated`, `protected` → `auth-required`, `error`/`timeout`/
  `refused` → `responds` (answered, auth not established) or `unknown` (no
  HTTP response). `skipped` is unchanged but now always carries a
  `probeReason` saying what lanleak did not establish. A skipped or unknown
  probe is never counted as an exposure — and never as a clean result either.
  `--strict` still fails only on a **proven** exposure (`unauthenticated` on a
  LAN-visible listener).
- Text output now prints a one-line legend for the classification and probe
  vocabulary, so a non-networker can read the report without a glossary.
- Prometheus `lanleak_listener_info` carries the same `probe` label values, so
  dashboards keyed on `probe="ok"` must switch to `probe="unauthenticated"`.

### Added

- **Service-specific remediation registry.** Advice is now keyed to the
  detected service: `fix:` lines name the service and the command to run,
  `note:` lines flag services whose LAN visibility is their intended function
  (macOS Continuity/rapportd, AirPlay) instead of telling the user to bind
  them to loopback, and unknown services get conditional advice ("bind to
  127.0.0.1 if LAN access is not intentional"). Repeated identical advice is
  printed once per service.
- JSON output gained a `legend` object (classification + probe definitions),
  a per-listener `remediation` object (`kind` + `text`) for LAN-visible
  listeners, and `probeReason` for unchecked services. SARIF results carry the
  same remediation text and probe reason.

## [0.20.1] - 2026-12-17

### Fixed

- MCP server no longer crashes with an unhandled EPIPE when the client
  disconnects mid-response; it exits cleanly (code 0) instead.

## [0.20.0] - 2026-12-17

### Added

- Interface attribution: each listener bound to a local interface address
  is labeled with its interface (`iface:en0` etc.) via `ifconfig` (macOS)
  or `ip -o addr` (Linux); appears in text, JSON, and SARIF properties.
  IPv4 and IPv6 addresses both parsed. Best-effort: attribution is
  silently skipped when the collector is unavailable or on Windows.

## [0.19.0] - 2026-12-17

### Added

- Opt-in Host-header acceptance diagnostic (`--check-host-header`):
  accepted/rejected/inconclusive with evidence and limitations. Explicitly
  not a DNS-rebinding vulnerability verdict.

## [0.18.0] - 2026-12-17

### Added

- Baseline policy gate (`--policy <file>`): allow-list reusing the ignore
  grammar; LAN-visible listeners outside the allow set are violations and
  the process exits 1 (text/JSON output).

## [0.17.0] - 2026-12-17

### Added

- Service-specific security checks via an extensible registry. First
  check: `ollama-noauth` (pass/fail/unknown with evidence and limitations)
  in text, JSON, and SARIF properties.

## [0.16.1] - 2026-12-17

### Fixed

- Probes now target the actual bind address for specific-IP listeners
  (previously always 127.0.0.1, which missed LAN-only no-auth services).
- Spawn tests skip cleanly on machines without `lsof`/`ss` collectors.

## [0.16.0] - 2026-12-17

### Added

- Prometheus exposition metrics (`--prometheus`): per-classification
  gauges, no-auth exposure gauge, firewall series, per-listener info
  metrics with label escaping.

## [0.15.2] - 2026-12-17

### Changed

- npm metadata polish: search-tuned description, keywords,
  repository/homepage fields. README gained a risk-boundary paragraph.
  (Published as a MINOR; under VERSIONING.md this is a PATCH-class change.)

## [0.15.1] - 2026-12-17

### Changed

- Version bump only. The 0.15.0 staged-publish slot wedged in npm's
  backend (invisible to `stage list`, blocking re-publish with E409);
  0.15.1 was staged fresh and superseded before approval.

## [0.15.0] - 2026-12-17

### Added

- Docker enrichment: entries labeled with container names from
  `docker ps` when the CLI/daemon is present; silently skipped otherwise.

### Tests

- Seeded chaos/fuzz suite (`tests/chaos.test.js`): mutated-garbage parser
  fuzzing plus live listener churn mid-audit.

## [0.14.0] - 2026-12-17

### Added

- Snapshot/diff drift detection (`snapshot`, `diff`): added/removed/
  changed LAN-visible listeners by `app:port`, text and JSON output,
  `--strict`-aware.

## [0.13.0] - 2026-12-17

### Added

- Agent-friendly everywhere: repo-root `AGENTS.md`, per-runtime setup docs
  (`docs/agents.md` for Claude Code/OpenCode/Cursor/VS Code), and
  cross-runtime shell-tool names in the hook gate.

## [0.12.0] - 2026-12-17

### Added

- `--ignore <file>` patterns (`app`, `app:port`, `:port`, `app:*`) to
  silence known-safe listeners in CLI output.

## [0.11.0] - 2026-12-17

### Added

- `lanleak_selftest` MCP tool reusing the kernel self-test, returning the
  verdict as structured JSON.

## [0.10.0] - 2026-12-17

### Added

- MCP stdio server (`lanleak mcp`): zero-dependency JSON-RPC with
  `initialize` (protocol negotiation), `tools/list`, and `tools/call`;
  `lanleak_audit` returns the `--json` report shape.

## [0.9.0] - 2026-12-17

### Added

- Firewall state via `system_profiler SPFirewallDataType` fallback when
  `socketfilterfw` is absent (live `on` reading where the binary is
  missing; `unknown` preserved otherwise).

## [0.8.1] - 2026-12-17

### Fixed

- Ship plain JavaScript instead of TypeScript: Node refuses type
  stripping for files under `node_modules`, which broke the installed
  npm bin (`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`).

## [0.8.0] - 2026-12-17

### Added

- Best-effort macOS firewall state (`parseFirewallState`, `unknown`
  fallback) in text/JSON/SARIF output; `audit()` returns
  `{entries, firewall}`.

### Changed

- Lean npm tarball via the `files` field (tests excluded).

## [0.7.0] - 2026-12-17

### Added

- `lanleak selftest`: Linux two-bind probe for CVE-2026-143532 restricted
  to the tool's own dummy listener; pure `interpretSelftest` verdict
  logic; honest not-applicable off Linux.

## [0.6.0] - 2026-12-17

### Added

- PostToolUse agent hook (`hooks/lanleak-posttooluse.js`): baseline-diff
  decision-block warning when a shell tool call opens a new LAN-visible
  listener; first run seeds the baseline silently.

## [0.5.0] - 2026-12-17

### Added

- Windows listener parser (`Get-NetTCPConnection` output, fixture-tested)
  wired into the shared parse/detect pipeline.

## [0.4.0] - 2026-12-17

### Added

- SARIF 2.1.0 output (`--sarif`): LAN-001 (error, LAN-visible + no-auth)
  and LAN-002 (warning, LAN-visible) rules with structured properties.

## [0.3.0] - 2026-12-17

### Added

- Counts-only SVG share card (`card`) and watch mode (`watch`).
- First git commit of the project; Linux `ss` parser corrected to read
  the Local column (not Peer), probe redirects no longer followed,
  IPv4/IPv6 duplicate collapse.
