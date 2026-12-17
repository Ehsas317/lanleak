#!/usr/bin/env node
// lanleak — what your laptop is serving to the café Wi-Fi?
// Parses every listening TCP port on your machine, maps it to the app that made it,
// tells you whether it is localhost-only or visible on your LAN, probes known
// services on loopback for missing authentication, and prints a one-line fix.
//
// Everything is local. Nothing scans other hosts. Nothing uploads.

import { execSync, spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import net from "node:net";
import http from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

export const VERSION = "0.21.1";

const APP_PORTS = {
  11434: { app: "ollama", probe: "/api/tags" },
  1234: { app: "lm studio", probe: "/v1/models" },
  8188: { app: "comfyui", probe: "/system_stats" },
  8888: { app: "jupyter", probe: "/api/status" },
  2375: { app: "docker", probe: "/version" },
  6379: { app: "redis" },
  5432: { app: "postgres" },
  3306: { app: "mysql" },
};

function appFor(command, port) {
  const known = APP_PORTS[port];
  if (known) return known;
  const cmd = (command || "").toLowerCase();
  // Order matters: "ollama" contains "llama", so ollama is checked first.
  if (cmd.includes("ollama")) return { app: "ollama", probe: "/api/tags" };
  if (cmd.includes("lm studio") || cmd.includes("lmstudio"))
    return { app: "lm studio", probe: "/v1/models" };
  if (cmd.includes("comfyui"))
    return { app: "comfyui", probe: "/system_stats" };
  if (cmd.includes("jupyter")) return { app: "jupyter", probe: "/api/status" };
  if (cmd.includes("docker")) return { app: "docker", probe: "/version" };
  if (cmd.includes("llama")) return { app: "llama.cpp", probe: "/health" };
  if (
    cmd.includes("open-webui") ||
    cmd.includes("openwebui") ||
    cmd.includes("open webui")
  )
    return { app: "open webui", probe: "/" };
  if (cmd.includes("mcp")) return { app: "mcp" };
  if (cmd.includes("vite")) return { app: "vite" };
  if (cmd.includes("next")) return { app: "next" };
  return { app: command || "unknown" };
}

function stripBrackets(address) {
  address = address.trim();
  if (address.length >= 2 && address.startsWith("[") && address.endsWith("]")) {
    return address.slice(1, -1);
  }
  return address;
}

function cleanAddress(address) {
  address = stripBrackets(address);
  address = address.toLowerCase();
  // IPv4-mapped IPv6 loopback: ::ffff:127.0.0.1
  const mapped = address.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) address = mapped[1];
  return address;
}

export function parseWindowsListeners(raw) {
  const listeners = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("LocalAddress")) continue; // header row
    // Format-Table rows are "<address> <port> <owningPid>"; the dashed
    // separator row fails the numeric-port check below and is skipped.
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) continue;
    const port = parseInt(parts[1], 10);
    if (isNaN(port) || port < 1 || port > 65535) continue;
    const pidToken = parts[2] || "";
    const pid = /^\d+$/.test(pidToken) ? pidToken : "";
    listeners.push({
      // Get-NetTCPConnection reports the owning PID, not the process name;
      // fingerprinting by port still identifies the well-known services.
      command: "",
      pid,
      address: cleanAddress(parts[0]),
      port,
    });
  }
  return listeners;
}

export function parseListeners(raw) {
  // Windows Get-NetTCPConnection table (LocalAddress/LocalPort/OwningProcess)
  // has its own column layout — detect it before the lsof/ss heuristics.
  // Neither lsof nor ss output ever contains "OwningProcess".
  if (/LocalAddress/.test(raw) && /OwningProcess/.test(raw)) {
    return parseWindowsListeners(raw);
  }
  const listeners = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("COMMAND") || trimmed.startsWith("State")) continue;
    const parts = trimmed.split(/\s+/);
    // macOS lsof: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME(TCP) (LISTEN)
    // Linux ss -Htlnpe: State Recv-Q Send-Q Local Peer [users:(("name",pid=N,fd=M))]
    let address = "";
    let command = parts[0];
    let pid = "";
    if (trimmed.includes("(LISTEN)")) {
      // lsof output — NAME is in the last meaningful token before "(LISTEN)"
      if (command) command = command.toLowerCase();
      const commandParts = parts.filter((p) => p !== "(LISTEN)");
      const nameToken = commandParts[commandParts.length - 1];
      if (!nameToken) continue;
      pid = parts[1] || "";
      const m = nameToken.match(/^(.*):(\d+)$/);
      if (!m) continue;
      address = m[1];
      const port = parseInt(m[2], 10);
      if (isNaN(port) || port < 1 || port > 65535) continue;
      listeners.push({ command, pid, address: cleanAddress(address), port });
      continue;
    }
    // ss-style: Local Address:Port is the 4th field. The last field is the Peer
    // (usually 0.0.0.0:*) — parsing that would lose every Linux listener.
    const local = parts[3];
    if (!local) continue;
    const m = local.match(/^(.*):(\d+)$/);
    if (!m) continue;
    const port = parseInt(m[2], 10);
    if (isNaN(port) || port < 1 || port > 65535) continue;
    const users = trimmed.match(/users:\(\("([^"]+)",pid=(\d+)/);
    command = users ? users[1].toLowerCase() : "ss";
    pid = users ? users[2] : "";
    address = m[1];
    listeners.push({ command, pid, address: cleanAddress(address), port });
  }
  return listeners;
}

export function classify(address, port) {
  if (!address || !Number.isInteger(port) || port < 1 || port > 65535)
    return "unknown";
  const a = cleanAddress(address);
  if (
    a === "localhost" ||
    a === "::1" ||
    a === "127.0.0.1" ||
    a.startsWith("127.")
  )
    return "loopback-only";
  if (a === "*" || a === "0.0.0.0" || a === "::") return "lan-visible";
  // anything else (specific LAN IP, :: etc.) — if we can't verify loopback it is effectively reachable
  if (a === "") return "unknown";
  return "lan-visible";
}

export function fingerprint(command, port) {
  return appFor(command, port);
}

// Remediation registry. Advice is service-specific where lanleak knows the
// service, deliberately conditional where LAN access may be intended, and it
// never tells the user to bind a by-design LAN service to loopback.
const REMEDIATIONS = [
  {
    match: "ollama",
    text: "set OLLAMA_HOST=127.0.0.1 (or: docker run -p 127.0.0.1:11434:11434 ...)",
  },
  {
    match: "docker",
    text: "bind Docker ports with -p 127.0.0.1:<hostport>:<contport> instead of -p <port>:<port>",
  },
  { match: "jupyter", text: "jupyter lab --ip=127.0.0.1 --no-browser" },
  {
    match: "comfyui",
    text: "drop --listen (ComfyUI binds 127.0.0.1 by default)",
  },
  {
    match: "lm studio",
    text: "set LM Studio's server host to 127.0.0.1 (Preferences → Server)",
  },
  {
    match: "lmstudio",
    text: "set LM Studio's server host to 127.0.0.1 (Preferences → Server)",
  },
  {
    match: "open webui",
    text: "docker run -p 127.0.0.1:3000:8080 ... (bind the published port to loopback)",
  },
  {
    match: "open-webui",
    text: "docker run -p 127.0.0.1:3000:8080 ... (bind the published port to loopback)",
  },
  {
    match: "openwebui",
    text: "docker run -p 127.0.0.1:3000:8080 ... (bind the published port to loopback)",
  },
  {
    match: "mcp",
    text: "run the MCP server bound to 127.0.0.1 — never 0.0.0.0 without auth",
  },
  { match: "llama", text: "start llama-server with --host 127.0.0.1" },
  {
    match: "postgres",
    text: "bind to loopback, e.g. docker -p 127.0.0.1:<port>:<port> (databases must never be LAN-visible without auth)",
  },
  {
    match: "mysql",
    text: "bind to loopback, e.g. docker -p 127.0.0.1:<port>:<port> (databases must never be LAN-visible without auth)",
  },
  {
    match: "redis",
    text: "bind to loopback, e.g. docker -p 127.0.0.1:<port>:<port> (databases must never be LAN-visible without auth)",
  },
  {
    match: "node",
    text: "drop --host 0.0.0.0 or run with --host 127.0.0.1",
  },
  { match: "vite", text: "drop --host 0.0.0.0 or run with --host 127.0.0.1" },
  { match: "next", text: "drop --host 0.0.0.0 or run with --host 127.0.0.1" },
];

// macOS services whose LAN visibility is their intended function. Binding
// these to loopback breaks Continuity, AirPlay, or device discovery. Matched
// on the process name only, so "airplay-demo/server.py" is not AirPlay.
const EXPECTED_LAN = {
  rapportd:
    "macOS Continuity/hand-off — LAN visibility is normal; leave it unless you disable those features",
  airplay:
    "AirPlay receiver — LAN visibility is normal; leave it unless you turn AirPlay off",
  airplayreceiver:
    "AirPlay receiver — LAN visibility is normal; leave it unless you turn AirPlay off",
};

// Agent and editor tooling: LAN access is sometimes deliberate (remote
// control from a phone), so the advice stays conditional.
const CONDITIONAL = [
  {
    match: "opencode",
    text: "LAN access may be intentional (remote control) — if it is not, bind to 127.0.0.1; if it is, keep it but require authentication",
  },
  {
    match: "claude",
    text: "LAN access may be intentional (remote control) — if it is not, bind to 127.0.0.1; if it is, keep it but require authentication",
  },
];

function processName(app) {
  const first =
    String(app || "")
      .trim()
      .toLowerCase()
      .split(/\s+/)[0] || "";
  return (first.split("/").pop() || first).replace(/\.(exe|app)$/, "");
}

export function remediationFor(app, address) {
  const lower = (app || "").toLowerCase();
  const expected = EXPECTED_LAN[processName(app)];
  if (expected) return { kind: "note", text: expected };
  // Conditional advice wins over the generic rules: "node .../opencode/..."
  // is agent tooling, not a generic Node server.
  const conditional = CONDITIONAL.find((r) => lower.includes(r.match));
  if (conditional) return { kind: "fix", text: conditional.text };
  const known = REMEDIATIONS.find((r) => lower.includes(r.match));
  if (known) return { kind: "fix", text: known.text };
  return {
    kind: "fix",
    text: `bind to 127.0.0.1 instead of <${address}> if LAN access is not intentional`,
  };
}

// Probe states say exactly what was and was not established: "responds"
// never means "safe", and "skipped" never means "clean".
export const PROBE_STATES = {
  unauthenticated:
    "served a 2xx JSON response with no credentials — the request went through",
  "auth-required": "asked for credentials (401/403)",
  responds:
    "answered the request, but authentication was not established (redirect, non-JSON 200, 404, 5xx, ...)",
  unknown:
    "no HTTP response (connection refused, TLS-only service, or timeout)",
  skipped: "no safe probe was attempted — this service was not checked",
};

export function statusToProbe(status, contentType = "") {
  if (status === null || status === undefined) return "unknown";
  if (status >= 200 && status < 300) {
    // A 2xx that is not JSON is usually a login page or a UI, not an API
    // answer — it does not establish that data was served without
    // credentials. Counting it as an exposure would be a false positive.
    if (
      !String(contentType || "")
        .toLowerCase()
        .includes("json")
    )
      return "responds";
    return "unauthenticated";
  }
  if (status === 401 || status === 403) return "auth-required";
  // Any other HTTP answer proves the service responds but says nothing about
  // authentication — a redirect to a login page lands here too.
  return "responds";
}

function probeReasonFor(state, status, contentType) {
  if (state !== "responds") return null;
  const ct = String(contentType || "").toLowerCase();
  if (status >= 200 && status < 300) {
    return ct
      ? `answered ${status} with ${ct} — not an API answer, so credentials were not established (a login page lands here)`
      : `answered ${status} without a content type — what was served is unknown, so credentials were not established`;
  }
  return `answered ${status} — authentication was not established`;
}

export function probeHostFor(address) {
  const a = cleanAddress(address || "");
  if (
    a === "" ||
    a === "localhost" ||
    a === "::1" ||
    a === "127.0.0.1" ||
    a.startsWith("127.") ||
    a === "*" ||
    a === "0.0.0.0" ||
    a === "::"
  ) {
    return "127.0.0.1";
  }
  if (a.includes("%")) return null; // IPv6 zone ids cannot be probed safely
  return a;
}

async function probeOnce(scheme, port, path, host) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1200);
  try {
    const res = await fetch(
      `${scheme}://${host.includes(":") ? "[" + host + "]" : host}:${port}${path}`,
      {
        method: "GET",
        signal: controller.signal,
        headers: { Accept: "application/json" },
        // Never follow redirects: following a 302 to a login page would read
        // as "answered with no auth" — the exact false positive we must avoid.
        redirect: "manual",
      },
    );
    const contentType = res.headers.get("content-type") || "";
    const state = statusToProbe(res.status, contentType);
    // Headers answered the question; don't download bodies, free the socket.
    res.body?.cancel().catch(() => {});
    return { state, reason: probeReasonFor(state, res.status, contentType) };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeService(port, path, host = "127.0.0.1") {
  try {
    return await probeOnce("http", port, path, host);
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError")
      return {
        state: "unknown",
        reason: "no HTTP response (probe timed out after 1.2s)",
      };
    // A TLS-only service resets/closes an HTTP probe connection. Retry once
    // over HTTPS before reporting the port as unreachable.
    try {
      return await probeOnce("https", port, path, host);
    } catch (err2) {
      if (err2 instanceof Error && err2.name === "AbortError")
        return {
          state: "unknown",
          reason: "no HTTP response (probe timed out after 1.2s)",
        };
      return {
        state: "unknown",
        reason: "no HTTP response (connection refused or TLS-only service)",
      };
    }
  }
}

export function dedupeListeners(listeners) {
  const seen = new Set();
  const out = [];
  for (const l of listeners) {
    // IPv4 + IPv6 wildcard sockets for the same process/port are one exposure.
    const key = `${l.command}|${l.pid}|${l.port}|${classify(l.address, l.port)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(l);
  }
  return out;
}

export function sortEntries(entries) {
  const rank = (c) => (c === "lan-visible" ? 0 : c === "loopback-only" ? 1 : 2);
  return [...entries].sort(
    (a, b) =>
      rank(a.classification) - rank(b.classification) ||
      a.port - b.port ||
      a.app.localeCompare(b.app),
  );
}

export function hasExposure(entries) {
  return entries.some(
    (e) => e.classification === "lan-visible" && e.probe === "unauthenticated",
  );
}

export function exposureKeys(entries) {
  return new Set(
    entries
      .filter((e) => e.classification === "lan-visible")
      .map((e) => `${e.app}:${e.port}`),
  );
}

export function diffNewExposures(prev, next) {
  const seen = exposureKeys(prev);
  return next.filter(
    (e) =>
      e.classification === "lan-visible" && !seen.has(`${e.app}:${e.port}`),
  );
}

export function parseHookInput(raw) {
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      return {
        toolName: typeof parsed.tool_name === "string" ? parsed.tool_name : "",
      };
    }
  } catch {
    // Not JSON — callers treat null as "unknown tool, audit anyway".
  }
  return null;
}

export function isShellToolName(toolName) {
  const t = (toolName || "").toLowerCase();
  // Empty/unknown tool names audit by default: warning late beats never.
  if (t === "") return true;
  // Agent runtimes name shell tools differently (Bash, shell, exec,
  // run_command, cmd, powershell, terminal) — accept the common spellings,
  // hyphens, underscores and compound names.
  return (
    t.includes("bash") ||
    t.includes("shell") ||
    t.includes("terminal") ||
    t.includes("exec") ||
    t.includes("cmd") ||
    t.includes("command") ||
    t.includes("powershell")
  );
}

// Only a credential-free answer is an exposure. A LAN-visible listener we
// could not check is a listener, not a proven leak.
export function exposureLabel(entry) {
  return entry.probe === "unauthenticated"
    ? "NEW EXPOSURE"
    : "NEW LAN LISTENER";
}

export function hookDecision(prev, current) {
  const fresh = diffNewExposures(prev, current);
  if (fresh.length === 0) return { blocked: false, fresh };
  const lines = fresh.map((e) => {
    const r = remediationFor(e.app, e.address);
    return `${e.app} ${e.address}:${e.port} (probe: ${e.probe}) — ${r.kind}: ${r.text}`;
  });
  // A by-design LAN service must not be told to bind loopback.
  const needsFix = fresh.some(
    (e) => remediationFor(e.app, e.address).kind === "fix",
  );
  return {
    blocked: true,
    fresh,
    reason:
      `lanleak: this tool call opened ${fresh.length} new LAN-visible ` +
      `listener(s): ${lines.join("; ")}. ` +
      (needsFix
        ? "Bind to 127.0.0.1 instead of a LAN address, or add authentication."
        : "No action needed for services whose LAN visibility is by design — unless you disable that feature."),
  };
}

export function interpretSelftest(probe) {
  if (probe.childGotConnection) {
    return {
      status: "hijackable",
      detail:
        "a second same-user process bound 127.0.0.1 over the dummy 0.0.0.0 " +
        "listener and received its loopback connection — the CVE-2026-143532 " +
        "two-bind takeover works here; update your kernel",
    };
  }
  if (probe.childBindRefused) {
    return {
      status: "not-exploitable",
      detail:
        "the kernel refused the second bind (127.0.0.1 over 0.0.0.0) — " +
        "the two-bind takeover does not work here",
    };
  }
  if (probe.parentGotConnection) {
    return {
      status: "not-exploitable",
      detail:
        "the second bind succeeded but loopback traffic still reached " +
        "the original wildcard listener",
    };
  }
  if (probe.childBindOk) {
    return {
      status: "inconclusive",
      detail:
        "the second bind succeeded but neither socket accepted the " +
        "test connection",
    };
  }
  return {
    status: "inconclusive",
    detail: "the probe child died without reporting a bind result",
  };
}

export function parseFirewallState(raw) {
  const text = (raw || "").toLowerCase();
  if (!text.trim()) return "unknown";
  // Sources: `socketfilterfw --getglobalstate` prints e.g. "State = 2"
  // (nonzero = enabled, zero = disabled). `system_profiler
  // SPFirewallDataType` prints a "Mode: Limit incoming connections..."
  // line only when the application firewall has an active mode, plus
  // explicit State lines. Anything we cannot confidently interpret
  // stays "unknown" rather than a guess — a wrong "off" on a security
  // tool is worse than no answer.
  if (
    /firewall is disabled/.test(text) ||
    /state\s*=\s*0(?!\d)/.test(text) ||
    /state:\s*off\b/.test(text) ||
    /firewall:\s*off\b/.test(text)
  ) {
    return "off";
  }
  if (
    /firewall is enabled/.test(text) ||
    /state\s*=\s*[1-9]\d*/.test(text) ||
    /state:\s*(on|enabled)\b/.test(text) ||
    /\bmode:\s*(limit incoming|block all|allow all)/.test(text)
  ) {
    return "on";
  }
  return "unknown";
}

export function renderText(entries, firewall = "unknown", policy = null) {
  const lines = ["# lanleak — what your laptop is serving"];
  if (firewall !== "unknown") lines.push(`  firewall: ${firewall}`);
  for (const e of entries) {
    lines.push(
      `  ${e.app}  ${e.address}:${e.port}  [${e.classification}]  probe: ${e.probe}${e.probeReason ? " (" + e.probeReason + ")" : ""}  pid ${e.pid || "-"}${e.container ? " container:" + e.container : ""}${e.interface ? " iface:" + e.interface : ""}`,
    );
  }
  const lan = entries.filter((e) => e.classification === "lan-visible");
  const lanNoAuth = lan.filter((e) => e.probe === "unauthenticated").length;
  lines.push(
    `  ${entries.length} listeners | ${lan.length} LAN-visible | ${lanNoAuth} LAN-visible with no auth`,
  );
  lines.push(
    "  loopback-only = bound to loopback, reachable only from this machine | lan-visible = bound beyond loopback, reachable from the network unless a firewall, VLAN, or client isolation blocks it",
  );
  lines.push(
    "  probe states: unauthenticated = served a 2xx JSON response with no credentials; auth-required = demanded 401/403; responds = answered, auth not established; unknown = no HTTP response; skipped = no safe probe",
  );
  const printedAdvice = new Set();
  for (const e of lan) {
    const r = remediationFor(e.app, e.address);
    const key = `${r.kind}:${e.app}:${r.text}`;
    if (printedAdvice.has(key)) continue;
    printedAdvice.add(key);
    lines.push(`  ${r.kind}: ${e.app} — ${r.text}`);
  }
  const findings = entries.flatMap((e) =>
    (e.checks || []).map((c) => ({ entry: e, check: c })),
  );
  for (const f of findings) {
    lines.push(
      `  finding: ${f.check.id} ${f.check.result.toUpperCase()} — ${f.check.evidence}`,
    );
    lines.push(`    limitations: ${f.check.limitations}`);
  }
  for (const e of entries) {
    if (!e.hostCheck) continue;
    lines.push(
      `  host-check: ${e.hostCheck.result.toUpperCase()} — ${e.hostCheck.evidence}`,
    );
    lines.push(`    limitations: ${e.hostCheck.limitations}`);
  }
  if (policy) {
    lines.push(
      `  policy: ${policy.violations.length} violation(s) of ${policy.lanVisibleCount} LAN-visible`,
    );
    for (const e of policy.violations) {
      lines.push(
        `    VIOLATION ${e.app} ${e.address}:${e.port} [${e.classification}] probe: ${e.probe}`,
      );
    }
  }
  return lines.join("\n");
}

export function renderJson(
  entries,
  version,
  firewall = "unknown",
  policy = null,
) {
  return JSON.stringify(
    {
      version,
      firewall,
      legend: {
        classification: {
          "loopback-only":
            "bound to loopback — reachable only from this machine",
          "lan-visible":
            "bound beyond loopback — reachable from the network unless a firewall, VLAN, or client isolation blocks it",
          unknown: "the bind address could not be classified",
        },
        probe: PROBE_STATES,
      },
      ...(policy ? { policy } : {}),
      listeners: entries.map((e) => ({
        app: e.app,
        address: e.address,
        port: e.port,
        pid: e.pid,
        command: e.command,
        ...(e.container ? { container: e.container } : {}),
        ...(e.checks ? { checks: e.checks } : {}),
        ...(e.hostCheck ? { hostCheck: e.hostCheck } : {}),
        ...(e.interface ? { interface: e.interface } : {}),
        ...(e.probeReason ? { probeReason: e.probeReason } : {}),
        ...(e.classification === "lan-visible"
          ? { remediation: remediationFor(e.app, e.address) }
          : {}),
        classification: e.classification,
        probe: e.probe,
      })),
      counts: {
        total: entries.length,
        lanVisible: entries.filter((e) => e.classification === "lan-visible")
          .length,
        noAuth: entries.filter(
          (e) =>
            e.classification === "lan-visible" && e.probe === "unauthenticated",
        ).length,
      },
    },
    null,
    2,
  );
}

export function renderSarif(entries, version, firewall = "unknown") {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "lanleak",
            version,
            rules: [
              {
                id: "LAN-001",
                name: "LanVisibleNoAuth",
                shortDescription: {
                  text: "LAN-visible service answers with no authentication",
                },
                fullDescription: {
                  text: "A service bound beyond loopback answered a credential-free probe on 127.0.0.1. Anyone on the same network can use it without a password.",
                },
                defaultConfiguration: { level: "error" },
              },
              {
                id: "LAN-002",
                name: "LanVisible",
                shortDescription: {
                  text: "Service is visible on the LAN",
                },
                fullDescription: {
                  text: "A service is bound beyond loopback. lanleak did not establish that it answers without credentials — the probe may have been skipped, may have failed, or the service may have demanded authentication. It is reachable by anyone on the same network.",
                },
                defaultConfiguration: { level: "warning" },
              },
            ],
          },
        },
        results: entries
          .filter((e) => e.classification === "lan-visible")
          .map((e) => {
            const exposed = e.probe === "unauthenticated";
            const remediation = remediationFor(e.app, e.address);
            return {
              ruleId: exposed ? "LAN-001" : "LAN-002",
              level: exposed ? "error" : "warning",
              message: {
                text:
                  `${e.app} listening on ${e.address}:${e.port} is LAN-visible` +
                  (exposed ? " and answers with no authentication" : "") +
                  `. ${remediation.kind === "note" ? "Note" : "Fix"}: ${remediation.text}`,
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: {
                      uri: `tcp://127.0.0.1:${e.port}/`,
                    },
                  },
                },
              ],
              properties: {
                app: e.app,
                address: e.address,
                port: e.port,
                pid: e.pid,
                command: e.command,
                classification: e.classification,
                probe: e.probe,
                ...(e.container ? { container: e.container } : {}),
                ...(e.checks ? { checks: e.checks } : {}),
                ...(e.interface ? { interface: e.interface } : {}),
                ...(e.probeReason ? { probeReason: e.probeReason } : {}),
                remediation: remediation.text,
              },
            };
          }),
        properties: { firewall },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

function promEscape(value) {
  return String(value)
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n");
}

export function renderPrometheus(entries, version, firewall = "unknown") {
  const byClass = { "loopback-only": 0, "lan-visible": 0, unknown: 0 };
  for (const e of entries) {
    if (e.classification in byClass) byClass[e.classification] += 1;
    else byClass.unknown += 1;
  }
  const noAuth = entries.filter(
    (e) => e.classification === "lan-visible" && e.probe === "unauthenticated",
  ).length;
  const lines = [
    `# lanleak ${version} — listening-port audit (see https://github.com/Ehsas317/lanleak)`,
    "# HELP lanleak_listeners_total Listening TCP ports by classification.",
    "# TYPE lanleak_listeners_total gauge",
    `lanleak_listeners_total{classification="loopback-only"} ${byClass["loopback-only"]}`,
    `lanleak_listeners_total{classification="lan-visible"} ${byClass["lan-visible"]}`,
    `lanleak_listeners_total{classification="unknown"} ${byClass.unknown}`,
    "# HELP lanleak_noauth_exposures LAN-visible services answering with no authentication.",
    "# TYPE lanleak_noauth_exposures gauge",
    `lanleak_noauth_exposures ${noAuth}`,
    "# HELP lanleak_firewall_on 1 when the macOS application firewall is on, 0 when off (no series when unknown).",
    "# TYPE lanleak_firewall_on gauge",
  ];
  if (firewall === "on") lines.push("lanleak_firewall_on 1");
  else if (firewall === "off") lines.push("lanleak_firewall_on 0");
  lines.push(
    "# HELP lanleak_listener_info Listening service (1 = present).",
    "# TYPE lanleak_listener_info gauge",
  );
  for (const e of entries) {
    lines.push(
      `lanleak_listener_info{app="${promEscape(e.app)}",address="${promEscape(e.address)}",port="${e.port}",classification="${promEscape(e.classification)}",probe="${promEscape(e.probe)}"} 1`,
    );
  }
  return lines.join("\n") + "\n";
}

export function renderCard(entries, version) {
  // Counts only, by construction: no addresses, ports, PIDs, or app names
  // are ever interpolated into the card, so it is safe to share publicly.
  const total = entries.length;
  const lanVisible = entries.filter(
    (e) => e.classification === "lan-visible",
  ).length;
  const noAuth = entries.filter(
    (e) => e.classification === "lan-visible" && e.probe === "unauthenticated",
  ).length;
  const stat = (x, value, color, label) =>
    `<text x="${x}" y="212" font-family="monospace" font-size="76" font-weight="bold" fill="${color}">${value}</text>` +
    `<text x="${x}" y="250" font-family="monospace" font-size="18" fill="#94a3b8">${label}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="880" height="360" viewBox="0 0 880 360" role="img" aria-label="lanleak audit counts">
  <rect width="880" height="360" rx="24" fill="#0b1220"/>
  <text x="48" y="76" font-family="monospace" font-size="46" fill="#e5e7eb">lanleak</text>
  <text x="48" y="112" font-family="monospace" font-size="20" fill="#94a3b8">what your laptop is serving to the café Wi-Fi</text>
  ${stat(48, total, "#e5e7eb", "LISTENERS")}
  ${stat(320, lanVisible, lanVisible > 0 ? "#fbbf24" : "#4ade80", "LAN-VISIBLE")}
  ${stat(592, noAuth, noAuth > 0 ? "#f87171" : "#4ade80", "NO-AUTH (LAN)")}
  <text x="48" y="328" font-family="monospace" font-size="16" fill="#64748b">lanleak v${version} · counts only — no ports, addresses, or app names in this card</text>
</svg>`;
}

function execOut(cmd) {
  try {
    return execSync(cmd, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch (err) {
    // lsof/ss/PowerShell can exit non-zero while still printing a usable
    // dump — use it. With no output at all, fail loudly instead of
    // reporting "0 listeners".
    const out = err?.stdout;
    if (typeof out === "string" && out.trim()) return out;
    throw new Error(
      `could not list listening ports (${cmd.split(" ")[0]} failed)`,
    );
  }
}

function runListPorts() {
  if (process.platform === "darwin") {
    return execOut("lsof -nP -iTCP -sTCP:LISTEN");
  }
  if (process.platform === "win32") {
    return execOut(
      'powershell -NoProfile -Command "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess"',
    );
  }
  return execOut("ss -Htlnpe");
}

let cachedFirewallState = null;

export function firewallState() {
  // Memoized per process: system_profiler can take seconds, and watch mode
  // re-audits every few seconds. A mid-watch firewall toggle is not picked
  // up until restart — acceptable; ports are what watch tracks.
  if (cachedFirewallState !== null) return cachedFirewallState;
  cachedFirewallState = detectFirewallState();
  return cachedFirewallState;
}

function detectFirewallState() {
  if (process.platform !== "darwin") return "unknown";
  // Primary: socketfilterfw (fast, direct). Absent on some macOS installs.
  try {
    const out = execSync("/usr/libexec/socketfilterfw --getglobalstate", {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const state = parseFirewallState(out);
    if (state !== "unknown") return state;
  } catch (err) {
    const out = err?.stdout;
    if (typeof out === "string" && out.trim()) {
      const state = parseFirewallState(out);
      if (state !== "unknown") return state;
    }
  }
  // Fallback: system_profiler (slower, but present where socketfilterfw is not).
  try {
    const out = execSync("system_profiler SPFirewallDataType", {
      encoding: "utf8",
      timeout: 15000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return parseFirewallState(out);
  } catch {
    return "unknown";
  }
}

export function parseIgnorePatterns(text) {
  const patterns = [];
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const colon = line.lastIndexOf(":");
    if (colon === 0) {
      const port = Number(line.slice(1));
      if (Number.isInteger(port) && port >= 1 && port <= 65535) {
        patterns.push({ name: "", port });
      }
      continue;
    }
    if (colon > 0) {
      const name = line.slice(0, colon).trim().toLowerCase();
      const portPart = line.slice(colon + 1).trim();
      if (!name) continue;
      if (portPart === "*") {
        patterns.push({ name, port: null });
        continue;
      }
      const port = Number(portPart);
      if (Number.isInteger(port) && port >= 1 && port <= 65535) {
        patterns.push({ name, port });
      }
      continue; // unparseable name:port — skip (ignore files are user-curated)
    }
    patterns.push({ name: line.toLowerCase(), port: null });
  }
  return patterns;
}

export function applyIgnoreList(entries, patterns) {
  if (!patterns || patterns.length === 0) return entries;
  return entries.filter((e) => {
    const haystacks = [
      e.app || "",
      e.command || "",
      e.container || "",
      e.interface || "",
    ].map((s) => s.toLowerCase());
    return !patterns.some((p) => {
      const nameOk =
        !p.name || haystacks.some((h) => h.includes(p.name.toLowerCase()));
      const portOk =
        p.port === null || p.port === undefined || e.port === p.port;
      return nameOk && portOk;
    });
  });
}

export function diffSnapshots(before, after) {
  const keyOf = (e) => `${e.app}:${e.port}`;
  const lanOnly = (list) =>
    (list || []).filter((e) => e && e.classification === "lan-visible");
  const beforeMap = new Map(lanOnly(before).map((e) => [keyOf(e), e]));
  const afterMap = new Map(lanOnly(after).map((e) => [keyOf(e), e]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [key, e] of afterMap) {
    const b = beforeMap.get(key);
    if (!b) added.push(e);
    else if (b.probe !== e.probe || b.classification !== e.classification) {
      changed.push({ key, before: b, after: e });
    }
  }
  for (const [key, e] of beforeMap) {
    if (!afterMap.has(key)) removed.push(e);
  }
  return { added, removed, changed };
}

export function renderDiffText(diff) {
  const lines = ["# lanleak diff — vs snapshot"];
  lines.push(`  ADDED (${diff.added.length}):`);
  if (diff.added.length === 0) lines.push("    (none)");
  for (const e of diff.added) {
    lines.push(
      `    + ${e.app} ${e.address}:${e.port} [${e.classification}] probe: ${e.probe} pid ${e.pid || "-"} — ${remediationFor(e.app, e.address).kind}: ${remediationFor(e.app, e.address).text}`,
    );
  }
  lines.push(`  REMOVED (${diff.removed.length}):`);
  if (diff.removed.length === 0) lines.push("    (none)");
  for (const e of diff.removed) {
    lines.push(
      `    - ${e.app} ${e.address}:${e.port} [${e.classification}] probe: ${e.probe} pid ${e.pid || "-"}`,
    );
  }
  lines.push(`  CHANGED (${diff.changed.length}):`);
  if (diff.changed.length === 0) lines.push("    (none)");
  for (const c of diff.changed) {
    const parts = [];
    if (c.before.probe !== c.after.probe) {
      parts.push(`probe ${c.before.probe} -> ${c.after.probe}`);
    }
    if (c.before.classification !== c.after.classification) {
      parts.push(`[${c.before.classification} -> ${c.after.classification}]`);
    }
    lines.push(
      `    ~ ${c.after.app} ${c.after.address}:${c.after.port} ${parts.join(" ")}`,
    );
  }
  lines.push(
    `  +${diff.added.length} added | -${diff.removed.length} removed | ~${diff.changed.length} changed`,
  );
  return lines.join("\n");
}

export function parseDockerPorts(raw) {
  const mappings = [];
  for (const line of String(raw).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // Format is "name<sep>host:port->container/proto, ..." where the
    // separator may be a tab, pipe, or spaces depending on --format.
    const tokens = trimmed.replaceAll("|", " ").split(/\s+/).filter(Boolean);
    if (tokens.length < 2) continue;
    const name = tokens[0];
    const portsField = tokens.slice(1).join("");
    for (const part of portsField.split(",")) {
      // Accepts "[::]:8080->80/tcp", "0.0.0.0:9000-9002->9000-9002/tcp", ...
      const m = part.match(
        /^(?:.*?:)?(\d+)(?:-\d+)?->(\d+)(?:-\d+)?\/(tcp|udp)$/i,
      );
      if (!m) continue;
      if (m[3].toLowerCase() !== "tcp") continue; // audit is TCP-only
      mappings.push({
        container: name,
        hostPort: Number(m[1]),
        containerPort: Number(m[2]),
      });
    }
  }
  return mappings;
}

export function applyDockerEnrichment(entries, mappings) {
  if (!mappings || mappings.length === 0) return entries;
  return entries.map((e) => {
    const m = mappings.find((x) => x.hostPort === e.port);
    if (!m) return e;
    return { ...e, container: m.container };
  });
}

function dockerPortMappings() {
  try {
    const out = execSync('docker ps --format "{{.Names}}|{{.Ports}}"', {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return parseDockerPorts(out);
  } catch {
    // Docker CLI or daemon absent: enrichment is best-effort, skip silently.
    return [];
  }
}

export function ollamaSecurityCheck(probe) {
  const target = probe.probeHost
    ? `${probe.probeHost}:${probe.port}`
    : "an unprobeable bind address";
  const evidence =
    probe.probe === "unauthenticated"
      ? `GET /api/tags answered 2xx without credentials via loopback probe to ${target}`
      : probe.probe === "auth-required"
        ? `GET /api/tags demanded authentication (401/403) via loopback probe to ${target}`
        : probe.probe === "responds"
          ? `GET /api/tags answered, but authentication was not established (redirect or non-2xx status) via loopback probe to ${target}`
          : `GET /api/tags probe ended ${probe.probe} via loopback probe to ${target}`;
  return {
    id: "ollama-noauth",
    service: "ollama",
    result:
      probe.probe === "unauthenticated"
        ? "fail"
        : probe.probe === "auth-required"
          ? "pass"
          : "unknown",
    evidence,
    limitations:
      "Only GET /api/tags was probed; other endpoints may differ. A pass does not prove every endpoint requires auth, and a fail does not prove remote exploitability.",
  };
}

const SERVICE_CHECKS = {
  ollama: ollamaSecurityCheck,
};

export function evaluateChecks(input) {
  const check = SERVICE_CHECKS[input.app];
  return check ? [check(input)] : [];
}

export function evaluatePolicy(entries, allowPatterns) {
  const lanVisible = (entries || []).filter(
    (e) => e.classification === "lan-visible",
  );
  const violations = applyIgnoreList(lanVisible, allowPatterns || []);
  return {
    violations,
    allowedCount: lanVisible.length - violations.length,
    lanVisibleCount: lanVisible.length,
  };
}

export function probeWithHostHeader(port, path, connectHost, hostHeader) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => {
      if (!settled) {
        settled = true;
        resolve(v);
      }
    };
    const req = http.request(
      {
        host: connectHost,
        port,
        path,
        method: "GET",
        headers: { Host: hostHeader, Accept: "application/json" },
      },
      (res) => {
        res.resume();
        res.on("end", () => done(res.statusCode ?? null));
        res.on("error", () => done(null));
      },
    );
    req.setTimeout(1200, () => {
      req.destroy();
      done(null);
    });
    req.on("error", () => done(null));
    req.end();
  });
}

export function evaluateHostCheck(input) {
  const { legitProbe, foreignStatus, foreignHost, target } = input;
  const limitations =
    "Host-header acceptance alone does not prove DNS-rebinding exploitability; reverse proxies and virtual hosts may accept any Host legitimately. Only status classes were compared.";
  if (legitProbe !== "unauthenticated") {
    return {
      result: "inconclusive",
      foreignHost,
      foreignStatus: foreignStatus ?? null,
      evidence: `legitimate probe ended ${legitProbe}; foreign-Host behavior not established for ${target}`,
      limitations,
    };
  }
  if (foreignStatus === null || foreignStatus === undefined) {
    return {
      result: "inconclusive",
      foreignHost,
      foreignStatus: null,
      evidence: `foreign Host ${foreignHost} probe to ${target} produced no HTTP response`,
      limitations,
    };
  }
  if (foreignStatus >= 200 && foreignStatus < 300) {
    return {
      result: "accepted",
      foreignHost,
      foreignStatus,
      evidence: `foreign Host ${foreignHost} answered ${foreignStatus} like the legitimate Host at ${target}`,
      limitations,
    };
  }
  if ([400, 401, 403, 404, 421].includes(foreignStatus)) {
    return {
      result: "rejected",
      foreignHost,
      foreignStatus,
      evidence: `foreign Host ${foreignHost} rejected with ${foreignStatus} at ${target} while legitimate Host answered 2xx`,
      limitations,
    };
  }
  return {
    result: "inconclusive",
    foreignHost,
    foreignStatus,
    evidence: `foreign Host ${foreignHost} answered ${foreignStatus} at ${target}; inconclusive`,
    limitations,
  };
}

export function parseInterfaceAddrs(raw) {
  const map = {};
  let current = null;
  for (const line of String(raw).split(/\r?\n/)) {
    // Linux `ip -o addr`: "2: eth0    inet 192.168.1.20/24 scope global eth0"
    const linux = line.match(/^\d+:\s+([^\s:@]+)[@\s]/);
    if (linux) current = linux[1];
    // BSD/macOS ifconfig: "en0: flags=8863<...>"
    const bsd = line.match(/^([A-Za-z0-9_.-]+):\s+flags=/);
    if (bsd) current = bsd[1];
    const inet = line.match(/\binet6?\s+(\S+)/);
    if (inet && current) {
      const addr = cleanAddress(inet[1].split("/")[0]);
      if (addr) map[addr] = current;
    }
  }
  return map;
}

export function applyInterfaceEnrichment(entries, addrMap) {
  if (!addrMap || Object.keys(addrMap).length === 0) return entries;
  return entries.map((e) => {
    const iface = addrMap[e.address];
    return iface ? { ...e, interface: iface } : e;
  });
}

function interfaceAddrs() {
  try {
    const cmd =
      process.platform === "darwin"
        ? "ifconfig"
        : process.platform === "linux"
          ? "ip -o addr"
          : null;
    if (!cmd) return {};
    const out = execSync(cmd, {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    });
    return parseInterfaceAddrs(out);
  } catch {
    // Collector unavailable: interface attribution is best-effort.
    return {};
  }
}

export async function audit(opts = {}) {
  const raw = runListPorts();
  const listeners = dedupeListeners(parseListeners(raw));
  const foreignHost =
    "lanleak-host-check-" + Math.random().toString(36).slice(2, 8) + ".invalid";
  const entries = await Promise.all(
    listeners.map(async (l) => {
      const { app, probe } = fingerprint(l.command, l.port);
      const probeHost = probe ? probeHostFor(l.address) : null;
      const probeResult =
        probe && probeHost
          ? await probeService(l.port, probe, probeHost)
          : null;
      const state = probeResult ? probeResult.state : "skipped";
      const probeReason = probeResult
        ? probeResult.reason
        : probe
          ? "no local address to probe (IPv6 zone id)"
          : `no known probe path for ${app}`;
      const hostCheck =
        opts.checkHostHeader &&
        probe &&
        probeHost &&
        state === "unauthenticated"
          ? evaluateHostCheck({
              legitProbe: state,
              foreignStatus: await probeWithHostHeader(
                l.port,
                probe,
                probeHost,
                foreignHost,
              ),
              foreignHost,
              target: `${probeHost}:${l.port}`,
            })
          : null;
      const checks = evaluateChecks({
        app,
        probe: state,
        probeHost,
        port: l.port,
      });
      return {
        app,
        address: l.address,
        port: l.port,
        pid: l.pid,
        command: l.command,
        classification: classify(l.address, l.port),
        probe: state,
        ...(checks.length ? { checks } : {}),
        ...(hostCheck ? { hostCheck } : {}),
        ...(probeReason ? { probeReason } : {}),
      };
    }),
  );
  const enriched = applyInterfaceEnrichment(
    applyDockerEnrichment(sortEntries(entries), dockerPortMappings()),
    interfaceAddrs(),
  );
  const visible = applyIgnoreList(enriched, opts.ignore || []);
  return { entries: visible, firewall: firewallState() };
}

// Probe child for the kernel self-test: tries to bind 127.0.0.1:<port> over
// an existing 0.0.0.0:<port> dummy listener and reports, as JSON lines,
// whether the bind succeeded and whether it received the test connection.
// Runs as a child process (same user) — like the sandboxed-agent attacker.
const SELFTEST_CHILD = `
const net = require("node:net");
const port = Number(process.argv[1]);
const server = net.createServer((sock) => {
  process.stdout.write(JSON.stringify({ type: "connection" }) + "\\n");
  sock.destroy();
});
server.on("error", (err) => {
  process.stdout.write(JSON.stringify({ type: "bind-error", code: err.code || "error" }) + "\\n");
  process.exit(0);
});
server.listen(port, "127.0.0.1", () => {
  process.stdout.write(JSON.stringify({ type: "listening" }) + "\\n");
  setTimeout(() => {
    process.stdout.write(JSON.stringify({ type: "timeout" }) + "\\n");
    process.exit(0);
  }, 2500);
});
`;

export async function runKernelSelftest() {
  if (process.platform !== "linux") {
    return {
      applicable: false,
      reason: `CVE-2026-143532 affects Linux kernels since 4.11 (this platform: ${process.platform})`,
    };
  }
  // Dummy victim listener on an ephemeral wildcard port. This is the ONLY
  // socket the self-test ever tries to take over — no other port is touched.
  const dummy = net.createServer();
  let parentGotConnection = false;
  dummy.on("connection", (sock) => {
    parentGotConnection = true;
    sock.destroy();
  });
  await new Promise((resolve, reject) => {
    dummy.once("error", reject);
    dummy.listen(0, "0.0.0.0", () => resolve());
  });
  const address = dummy.address();
  if (!address || typeof address === "string") {
    dummy.close();
    return {
      applicable: true,
      verdict: {
        status: "inconclusive",
        detail: "could not determine the dummy listener ephemeral port",
      },
    };
  }
  const port = address.port;
  let childBindOk = false;
  let childBindRefused = false;
  let childGotConnection = false;
  try {
    const child = spawn(
      process.execPath,
      ["--input-type=commonjs", "-e", SELFTEST_CHILD, String(port)],
      { stdio: ["ignore", "pipe", "ignore"] },
    );
    let buf = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buf += chunk;
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.type === "listening") childBindOk = true;
          else if (msg.type === "connection") childGotConnection = true;
          else if (msg.type === "bind-error") childBindRefused = true;
        } catch {
          // Partial/garbled line — ignore.
        }
      }
    });
    const deadline = Date.now() + 3000;
    while (
      !childBindOk &&
      !childBindRefused &&
      child.exitCode === null &&
      Date.now() < deadline
    ) {
      await new Promise((r) => setTimeout(r, 25));
    }
    if (childBindOk) {
      await new Promise((resolve) => {
        const sock = net.connect(port, "127.0.0.1", () => {
          sock.destroy();
          resolve();
        });
        sock.once("error", () => resolve());
        setTimeout(() => {
          sock.destroy();
          resolve();
        }, 1500);
      });
      // Brief settle so the child can report whether it accepted.
      await new Promise((r) => setTimeout(r, 600));
    }
    child.kill("SIGKILL");
  } catch {
    // Spawn failure etc. — fall through; interpretSelftest maps the
    // (incomplete) probe to inconclusive unless we learned otherwise.
  }
  dummy.close();
  return {
    applicable: true,
    verdict: interpretSelftest({
      childBindOk,
      childBindRefused,
      childGotConnection,
      parentGotConnection,
    }),
  };
}

const WATCH_INTERVAL_MS = 5000;

const USAGE = `lanleak — what is your laptop serving to the café Wi-Fi?

Usage:
  node src/lanleak.js            run the audit and print a report
  node src/lanleak.js --json     run the audit and print JSON
  node src/lanleak.js --sarif    print SARIF 2.1.0 (for code-scanning upload)
  node src/lanleak.js --strict   exit 1 if any LAN-visible service answers with no auth
  node src/lanleak.js card       print a counts-only SVG share card
  node src/lanleak.js watch      watch for new LAN-visible listeners (Ctrl+C to stop)
  node src/lanleak.js selftest   Linux: is CVE-2026-143532 exploitable here? (own-socket probe)
  node src/lanleak.js mcp          MCP stdio server (tools: lanleak_audit, lanleak_selftest)
  node src/lanleak.js --ignore <file>  hide listeners matching ignore-file patterns
  node src/lanleak.js snapshot [file]  save a JSON snapshot (stdout if no file)
  node src/lanleak.js diff <file>      compare current audit vs a saved snapshot
  node src/lanleak.js --prometheus     print Prometheus exposition metrics
  node src/lanleak.js --policy <file>  exit 1 if LAN-visible listeners fall outside the allow policy
  node src/lanleak.js --check-host-header  opt-in: test Host-header acceptance on probed services
  node src/lanleak.js --help     print this usage
  node src/lanleak.js --version

Everything is local: the audit reads your own listening ports and probes them on loopback.
`;

const MCP_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"];

const LANLEAK_AUDIT_TOOL = {
  name: "lanleak_audit",
  description:
    "Audit this machine's listening TCP ports: fingerprint each service " +
    "(Ollama, LM Studio, ComfyUI, Jupyter, Docker, ...), classify " +
    "loopback-only vs LAN-visible, probe known services on loopback for " +
    "missing authentication, and return one-line fixes. Read-only; " +
    "probes never leave loopback.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
};

const LANLEAK_SELFTEST_TOOL = {
  name: "lanleak_selftest",
  description:
    "Linux only: is CVE-2026-143532 (an unprivileged local process " +
    "taking over a 0.0.0.0 port via a two-bind sequence) exploitable " +
    "on this kernel? Probes only lanleak's own dummy listener on an " +
    "ephemeral port. Off Linux, reports applicable:false.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
};

function negotiateMcpVersion(requested) {
  return MCP_PROTOCOL_VERSIONS.includes(requested)
    ? requested
    : MCP_PROTOCOL_VERSIONS[0];
}

export async function handleMcpRequest(
  request,
  auditFn = audit,
  selftestFn = runKernelSelftest,
) {
  if (!request || typeof request !== "object" || Array.isArray(request)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  const isNotification = !("id" in request);
  const id = isNotification ? null : request.id;
  const respond = (result) => ({ jsonrpc: "2.0", id, result });
  const fail = (code, message) => ({
    jsonrpc: "2.0",
    id,
    error: { code, message },
  });
  try {
    switch (request.method) {
      case "initialize": {
        if (isNotification) return null;
        return respond({
          protocolVersion: negotiateMcpVersion(request.params?.protocolVersion),
          capabilities: { tools: {} },
          serverInfo: { name: "lanleak", version: VERSION },
        });
      }
      case "ping":
        return isNotification ? null : respond({});
      case "tools/list":
        return isNotification
          ? null
          : respond({ tools: [LANLEAK_AUDIT_TOOL, LANLEAK_SELFTEST_TOOL] });
      case "tools/call": {
        if (isNotification) return null;
        const name = request.params?.name;
        if (name === "lanleak_selftest") {
          try {
            const result = await selftestFn();
            const text = JSON.stringify(result);
            return respond({
              content: [{ type: "text", text }],
              structuredContent: result,
              isError: false,
            });
          } catch (err) {
            return respond({
              content: [
                {
                  type: "text",
                  text:
                    "lanleak selftest failed: " +
                    (err instanceof Error ? err.message : String(err)),
                },
              ],
              isError: true,
            });
          }
        }
        if (name !== "lanleak_audit") {
          return fail(-32602, "Unknown tool: " + String(name));
        }
        try {
          const { entries, firewall } = await auditFn();
          const text = renderJson(entries, VERSION, firewall);
          return respond({
            content: [{ type: "text", text }],
            structuredContent: JSON.parse(text),
            isError: false,
          });
        } catch (err) {
          return respond({
            content: [
              {
                type: "text",
                text:
                  "lanleak audit failed: " +
                  (err instanceof Error ? err.message : String(err)),
              },
            ],
            isError: true,
          });
        }
      }
      default:
        return isNotification
          ? null
          : fail(-32601, "Method not found: " + String(request.method));
    }
  } catch (err) {
    return isNotification
      ? null
      : fail(
          -32603,
          "Internal error: " +
            (err instanceof Error ? err.message : String(err)),
        );
  }
}

export async function handleMcpLine(
  line,
  auditFn = audit,
  selftestFn = runKernelSelftest,
) {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    return JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error" },
    });
  }
  const response = await handleMcpRequest(request, auditFn, selftestFn);
  return response === null ? null : JSON.stringify(response);
}

export async function runMcpServer(
  auditFn = audit,
  selftestFn = runKernelSelftest,
) {
  // Client disconnect mid-response closes our stdout pipe; exit cleanly
  // instead of crashing on the unhandled EPIPE.
  process.stdout.on("error", () => process.exit(0));
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    const responseLine = await handleMcpLine(line, auditFn, selftestFn);
    if (responseLine !== null) process.stdout.write(responseLine + "\n");
  }
}

export async function main(argv = process.argv.slice(2)) {
  const known = new Set([
    "--help",
    "-h",
    "--version",
    "--json",
    "-j",
    "--sarif",
    "--strict",
    "card",
    "watch",
    "selftest",
    "mcp",
    "--ignore",
    "snapshot",
    "diff",
    "--prometheus",
    "--policy",
    "--check-host-header",
  ]);
  const args = argv.slice();
  const help = args.includes("--help") || args.includes("-h");
  const version = args.includes("--version");
  const json = args.includes("--json") || args.includes("-j");
  const sarif = args.includes("--sarif");
  const strict = args.includes("--strict");
  const card = args.includes("card");
  const watch = args.includes("watch");
  const selftest = args.includes("selftest");
  const mcp = args.includes("mcp");
  const checkHostHeader = args.includes("--check-host-header");
  const prometheus = args.includes("--prometheus");
  const policyEq = args.find((a) => a.startsWith("--policy="));
  const policyIdx = args.indexOf("--policy");
  const policyPathFromArgs = policyEq
    ? policyEq.slice("--policy=".length)
    : policyIdx >= 0
      ? args[policyIdx + 1]
      : null;
  let policyPatterns = null;
  const ignoreEq = args.find((a) => a.startsWith("--ignore="));
  const ignoreIdx = args.indexOf("--ignore");
  const ignorePathFromArgs = ignoreEq
    ? ignoreEq.slice("--ignore=".length)
    : ignoreIdx >= 0
      ? args[ignoreIdx + 1]
      : null;
  let ignorePatterns = [];
  const afterToken = (flag) => {
    const i = args.indexOf(flag);
    if (i < 0) return null;
    const v = args[i + 1];
    return v && !v.startsWith("-") ? v : null;
  };
  const snapshotPath = args.includes("snapshot")
    ? afterToken("snapshot")
    : null;
  const diffPath = args.includes("diff") ? afterToken("diff") : null;
  const unknown = args.filter(
    (a) =>
      !known.has(a) &&
      a !== ignorePathFromArgs &&
      a !== policyPathFromArgs &&
      !(ignoreEq && a === ignoreEq) &&
      !(policyEq && a === policyEq) &&
      a !== snapshotPath &&
      a !== diffPath,
  );
  if (help) {
    console.log(USAGE);
    return;
  }
  if (version) {
    console.log(VERSION);
    return;
  }
  if (policyIdx >= 0 || policyEq) {
    if (!policyPathFromArgs || policyPathFromArgs.startsWith("-")) {
      console.error(USAGE);
      process.exit(2);
    }
    try {
      policyPatterns = parseIgnorePatterns(
        readFileSync(policyPathFromArgs, "utf8"),
      );
    } catch (err) {
      console.error(
        `lanleak: cannot read policy file ${policyPathFromArgs}: ${err instanceof Error ? err.message : String(err)}`,
      );
      process.exit(1);
    }
  }
  if (ignoreIdx >= 0 || ignoreEq) {
    if (!ignorePathFromArgs || ignorePathFromArgs.startsWith("-")) {
      console.error(USAGE);
      process.exit(2);
    }
    try {
      ignorePatterns = parseIgnorePatterns(
        readFileSync(ignorePathFromArgs, "utf8"),
      );
    } catch (err) {
      console.error(
        `lanleak: cannot read ignore file ${ignorePathFromArgs}: ${err instanceof Error ? err.message : String(err)}`,
      );
      process.exit(1);
    }
  }
  if (unknown.length) {
    console.error(USAGE);
    process.exit(2);
  }
  try {
    if (selftest) {
      const result = await runKernelSelftest();
      if (!result.applicable) {
        console.log(`lanleak selftest — not applicable: ${result.reason}`);
      } else {
        console.log(
          `lanleak selftest — ${result.verdict.status}: ${result.verdict.detail}`,
        );
        console.log(
          "Scope: tested only this tool's own dummy 0.0.0.0 listener on an " +
            "ephemeral port; no other port was touched.",
        );
      }
      return;
    }
    if (mcp) {
      await runMcpServer();
      return;
    }
    if (args.includes("snapshot")) {
      const { entries: snapEntries, firewall: snapFirewall } = await audit({
        ignore: ignorePatterns,
      });
      const snapText = renderJson(snapEntries, VERSION, snapFirewall);
      if (snapshotPath) {
        try {
          writeFileSync(snapshotPath, snapText + "\n");
        } catch (err) {
          console.error(
            `lanleak: cannot write snapshot ${snapshotPath}: ${err instanceof Error ? err.message : String(err)}`,
          );
          process.exit(1);
        }
        console.log(
          `lanleak snapshot: saved ${snapEntries.length} listeners to ${snapshotPath}`,
        );
      } else {
        console.log(snapText);
      }
      return;
    }
    if (args.includes("diff")) {
      if (!diffPath) {
        console.error(USAGE);
        process.exit(2);
      }
      let before;
      try {
        before = JSON.parse(readFileSync(diffPath, "utf8"));
      } catch (err) {
        console.error(
          `lanleak: cannot read snapshot ${diffPath}: ${err instanceof Error ? err.message : String(err)}`,
        );
        process.exit(1);
      }
      if (!before || !Array.isArray(before.listeners)) {
        console.error(
          `lanleak: ${diffPath} is not a lanleak snapshot (expected --json output with a listeners array)`,
        );
        process.exit(1);
      }
      const { entries: curEntries, firewall: curFirewall } = await audit({
        ignore: ignorePatterns,
      });
      const diff = diffSnapshots(before.listeners, curEntries);
      if (json) {
        console.log(
          JSON.stringify(
            {
              version: VERSION,
              firewall: curFirewall,
              added: diff.added,
              removed: diff.removed,
              changed: diff.changed,
              counts: {
                added: diff.added.length,
                removed: diff.removed.length,
                changed: diff.changed.length,
              },
            },
            null,
            2,
          ),
        );
      } else {
        console.log(renderDiffText(diff));
      }
      if (strict && diff.added.some((e) => e.probe === "unauthenticated")) {
        process.exitCode = 1;
      }
      return;
    }
    const { entries, firewall } = await audit({
      ignore: ignorePatterns,
      checkHostHeader,
    });
    const policy = policyPatterns
      ? evaluatePolicy(entries, policyPatterns)
      : null;
    if (watch) {
      const lanCount = entries.filter(
        (e) => e.classification === "lan-visible",
      ).length;
      console.log(
        `# lanleak watch — baseline: ${entries.length} listeners, ${lanCount} LAN-visible. ` +
          `Watching every ${WATCH_INTERVAL_MS / 1000}s for new LAN-visible listeners. Ctrl+C to stop.`,
      );
      let prev = entries;
      const tick = async () => {
        try {
          const { entries: cur } = await audit({
            ignore: ignorePatterns,
            checkHostHeader,
          });
          for (const e of diffNewExposures(prev, cur)) {
            // Only a credential-free answer is an exposure; a LAN-visible
            // listener we could not check is a listener, not a proven leak.
            const label = exposureLabel(e);
            const r = remediationFor(e.app, e.address);
            console.log(
              `${label}: ${e.app} ${e.address}:${e.port} [${e.classification}] probe: ${e.probe} — ${r.kind}: ${r.text}`,
            );
          }
          prev = cur;
        } catch (err) {
          console.error(
            `lanleak watch: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      };
      setInterval(() => {
        void tick();
      }, WATCH_INTERVAL_MS);
      return;
    }
    if (card) {
      console.log(renderCard(entries, VERSION));
      return;
    }
    if (sarif) console.log(renderSarif(entries, VERSION, firewall));
    else if (prometheus)
      console.log(renderPrometheus(entries, VERSION, firewall));
    else if (json) console.log(renderJson(entries, VERSION, firewall, policy));
    else console.log(renderText(entries, firewall, policy));
    if (strict && hasExposure(entries)) process.exitCode = 1;
    if (policy && policy.violations.length > 0) process.exitCode = 1;
  } catch (err) {
    console.error(
      `lanleak: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  main();
}
