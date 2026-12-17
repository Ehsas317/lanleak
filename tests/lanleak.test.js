import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  readFileSync,
  writeFileSync,
  mkdtempSync,
  rmSync,
  existsSync,
} from "node:fs";
import { tmpdir, networkInterfaces } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync, execSync, spawnSync, spawn } from "node:child_process";
import http from "node:http";

import {
  parseListeners,
  parseWindowsListeners,
  classify,
  fingerprint,
  renderText,
  renderJson,
  renderSarif,
  renderPrometheus,
  probeHostFor,
  evaluateChecks,
  evaluatePolicy,
  statusToProbe,
  remediationFor,
  exposureLabel,
  probeWithHostHeader,
  evaluateHostCheck,
  renderCard,
  probeService,
  dedupeListeners,
  sortEntries,
  hasExposure,
  diffNewExposures,
  parseHookInput,
  isShellToolName,
  hookDecision,
  interpretSelftest,
  handleMcpRequest,
  handleMcpLine,
  parseIgnorePatterns,
  applyIgnoreList,
  diffSnapshots,
  renderDiffText,
  parseDockerPorts,
  applyDockerEnrichment,
  parseInterfaceAddrs,
  applyInterfaceEnrichment,
  parseFirewallState,
  firewallState,
  VERSION,
} from "../src/lanleak.js";

const here = fileURLToPath(import.meta.url);
const repo = join(dirname(here), "..");

function hasCollector() {
  if (process.platform === "win32") return true;
  try {
    execSync(process.platform === "darwin" ? "which lsof" : "which ss", {
      stdio: "ignore",
    });
    return true;
  } catch {
    return false;
  }
}
const COLLECTOR_OK = hasCollector();
const itIfCollector = (name, fn) =>
  COLLECTOR_OK
    ? it(name, fn)
    : it(name, { skip: "no lsof/ss collector on this machine" }, fn);

function fixtureEntries() {
  const fixture = readFileSync(
    join(repo, "tests", "fixtures", "lsof-macos.txt"),
    "utf8",
  );
  return parseListeners(fixture).map((l) => ({
    app: fingerprint(l.command, l.port).app,
    address: l.address,
    port: l.port,
    pid: l.pid,
    command: l.command,
    classification: classify(l.address, l.port),
    probe: "skipped",
  }));
}

describe("parseListeners (lsof/macOS)", () => {
  it("parses the captured lsof fixture", () => {
    const fixture = readFileSync(
      join(repo, "tests", "fixtures", "lsof-macos.txt"),
      "utf8",
    );
    const listeners = parseListeners(fixture);
    assert.ok(
      listeners.length >= 1,
      `expected >= 1 listener, got ${listeners.length}`,
    );
    for (const l of listeners) {
      assert.ok(
        Number.isInteger(l.port) && l.port >= 1 && l.port <= 65535,
        `bad port ${l.port}`,
      );
      assert.equal(typeof l.address, "string");
      assert.notEqual(l.address.length, 0);
    }
  });

  it("parses a minimal lsof line", () => {
    const raw =
      "rapportd   1137 user   11u  IPv4 0x8c3e7ecd8f5f9bae      0t0  TCP *:50863 (LISTEN)\n";
    const [l] = parseListeners(raw);
    assert.equal(l.command, "rapportd");
    assert.equal(l.pid, "1137");
    assert.equal(l.address, "*");
    assert.equal(l.port, 50863);
  });

  it("parses a loopback lsof line", () => {
    const raw =
      "nectarlin  1645 user   32u  IPv4 0xc8ec1ad270b2d202      0t0  TCP 127.0.0.1:49478 (LISTEN)\n";
    const [l] = parseListeners(raw);
    assert.equal(l.address, "127.0.0.1");
    assert.equal(l.port, 49478);
  });

  it("skips header lines and unparseable lines", () => {
    const raw =
      "COMMAND     PID  USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n" +
      "not-a-line-at-all\n" +
      "rapportd   1137 user   11u  IPv4 0x8c3e7ecd8f5f9bae      0t0  TCP *:50863 (LISTEN)\n";
    const listeners = parseListeners(raw);
    assert.equal(listeners.length, 1);
    assert.equal(listeners[0].port, 50863);
  });

  it("skips out-of-range ports", () => {
    const raw =
      "rapportd   1137 user   11u  IPv4 0x8c3e7ecd8f5f9bae      0t0  TCP *:99999 (LISTEN)\n";
    assert.equal(parseListeners(raw).length, 0);
  });
});

describe("parseListeners (ss/Linux)", () => {
  it("parses the ss fixture using the Local column, not the Peer", () => {
    const raw = readFileSync(
      join(repo, "tests", "fixtures", "ss-linux.txt"),
      "utf8",
    );
    const listeners = parseListeners(raw);
    assert.ok(listeners.length >= 6, `expected >= 6, got ${listeners.length}`);

    const ollama = listeners.find((l) => l.port === 11434);
    assert.ok(ollama);
    assert.equal(ollama.command, "ollama");
    assert.equal(ollama.pid, "1234");
    assert.equal(ollama.address, "127.0.0.1");

    const pg = listeners.find((l) => l.port === 5432);
    assert.ok(pg);
    assert.equal(pg.address, "0.0.0.0");
    assert.equal(classify(pg.address, pg.port), "lan-visible");

    const ssh = listeners.find((l) => l.port === 22);
    assert.ok(ssh);
    assert.equal(ssh.address, "::");
    assert.equal(classify(ssh.address, ssh.port), "lan-visible");

    const v6loop = listeners.find((l) => l.port === 631);
    assert.ok(v6loop);
    assert.equal(v6loop.address, "::1");
    assert.equal(classify(v6loop.address, v6loop.port), "loopback-only");

    const noUsers = listeners.find((l) => l.port === 1234);
    assert.ok(noUsers);
    assert.equal(noUsers.command, "ss");
    assert.equal(noUsers.pid, "");
  });
});

describe("classify", () => {
  it("classifies loopback", () => {
    assert.equal(classify("127.0.0.1", 11434), "loopback-only");
    assert.equal(classify("::1", 3000), "loopback-only");
    assert.equal(classify("[::1]", 3000), "loopback-only");
    assert.equal(classify("127.0.0.2", 3000), "loopback-only");
    assert.equal(classify("::ffff:127.0.0.1", 3000), "loopback-only");
  });

  it("classifies all-interfaces and specific LAN", () => {
    assert.equal(classify("*", 50863), "lan-visible");
    assert.equal(classify("0.0.0.0", 11434), "lan-visible");
    assert.equal(classify("[::]", 3000), "lan-visible");
    assert.equal(classify("192.168.1.10", 8188), "lan-visible");
  });

  it("returns unknown for invalid input", () => {
    assert.equal(classify("127.0.0.1", 0), "unknown");
    assert.equal(classify("", 3000), "unknown");
    assert.equal(classify("127.0.0.1", 70000), "unknown");
  });
});

describe("fingerprint", () => {
  it("fingerprints known ports", () => {
    assert.deepEqual(fingerprint("anything", 11434), {
      app: "ollama",
      probe: "/api/tags",
    });
    assert.deepEqual(fingerprint("anything", 8188), {
      app: "comfyui",
      probe: "/system_stats",
    });
  });

  it("fingerprints by command name when the port is unknown", () => {
    assert.equal(fingerprint("ollama 0.3", 9999).app, "ollama");
    assert.equal(fingerprint("vite 5.0", 5173).app, "vite");
    assert.equal(fingerprint("llama-server", 8080).app, "llama.cpp");
    assert.equal(fingerprint("llama-server", 8080).probe, "/health");
    assert.equal(fingerprint("LM Studio", 9999).app, "lm studio");
  });

  it("falls back to the command itself", () => {
    assert.equal(fingerprint("rapportd", 50863).app, "rapportd");
  });
});

describe("dedupeListeners", () => {
  it("collapses IPv4/IPv6 wildcard duplicates but keeps distinct scopes", () => {
    const listeners = [
      { command: "rapportd", pid: "1137", address: "*", port: 50863 },
      { command: "rapportd", pid: "1137", address: "::", port: 50863 },
      { command: "rapportd", pid: "1137", address: "127.0.0.1", port: 50863 },
    ];
    assert.equal(dedupeListeners(listeners).length, 2);
  });
});

describe("sortEntries + hasExposure", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  it("sorts LAN-visible first, then by port", () => {
    const sorted = sortEntries([
      entry({ classification: "loopback-only", port: 100 }),
      entry({ classification: "lan-visible", port: 200 }),
      entry({ classification: "lan-visible", port: 50 }),
    ]);
    assert.deepEqual(
      sorted.map((e) => e.port),
      [50, 200, 100],
    );
    assert.equal(sorted[0].classification, "lan-visible");
  });

  it("hasExposure requires LAN-visible AND probe unauthenticated", () => {
    assert.equal(
      hasExposure([
        entry({ classification: "lan-visible", probe: "unauthenticated" }),
      ]),
      true,
    );
    assert.equal(
      hasExposure([
        entry({ classification: "loopback-only", probe: "unauthenticated" }),
      ]),
      false,
    );
    assert.equal(
      hasExposure([
        entry({ classification: "lan-visible", probe: "auth-required" }),
      ]),
      false,
    );
    assert.equal(hasExposure([]), false);
  });
});

describe("diffNewExposures (watch)", () => {
  const entry = (over) => ({
    app: "ollama",
    address: "*",
    port: 11434,
    pid: "1",
    command: "ollama",
    classification: "lan-visible",
    probe: "unauthenticated",
    ...over,
  });

  it("flags a brand-new LAN-visible listener", () => {
    const fresh = diffNewExposures([], [entry({})]);

    assert.equal(fresh.length, 1);
    assert.equal(fresh[0].app, "ollama");
    assert.equal(fresh[0].port, 11434);
  });

  it("ignores listeners already present in the baseline", () => {
    const baseline = [entry({})];
    assert.equal(diffNewExposures(baseline, [entry({})]).length, 0);
  });

  it("ignores new loopback-only listeners", () => {
    const fresh = diffNewExposures(
      [],
      [entry({ classification: "loopback-only", address: "127.0.0.1" })],
    );
    assert.equal(fresh.length, 0);
  });
});

describe("probeService (loopback integration)", () => {
  async function withServer(handler, fn) {
    const server = http.createServer(handler);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    try {
      await fn(port);
    } finally {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(() => resolve()));
    }
  }

  it("reports unauthenticated on a 200 answer with no credentials", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{}");
      },
      async (port) => {
        assert.equal(
          (await probeService(port, "/api/tags")).state,
          "unauthenticated",
        );
      },
    );
  });

  it("reports responds on a redirect to a login page (never follows)", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(302, { Location: "/login" });
        res.end();
      },
      async (port) => {
        assert.equal(
          (await probeService(port, "/api/status")).state,
          "responds",
        );
      },
    );
  });

  it("reports auth-required on 401", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(401);
        res.end();
      },
      async (port) => {
        assert.equal((await probeService(port, "/")).state, "auth-required");
      },
    );
  });

  it("reports responds on 404 (answered, but no data)", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(404);
        res.end();
      },
      async (port) => {
        assert.equal((await probeService(port, "/nope")).state, "responds");
      },
    );
  });

  it("reports unknown when the server never answers", async () => {
    await withServer(
      () => {
        // Intentionally never respond.
      },
      async (port) => {
        assert.equal((await probeService(port, "/")).state, "unknown");
      },
    );
  });

  it("probeHostFor maps wildcard/loopback to 127.0.0.1, specific IPs to themselves", () => {
    assert.equal(probeHostFor("*"), "127.0.0.1");
    assert.equal(probeHostFor("0.0.0.0"), "127.0.0.1");
    assert.equal(probeHostFor("::"), "127.0.0.1");
    assert.equal(probeHostFor("127.0.0.1"), "127.0.0.1");
    assert.equal(probeHostFor("::1"), "127.0.0.1");
    assert.equal(probeHostFor("localhost"), "127.0.0.1");
    assert.equal(probeHostFor("192.168.1.20"), "192.168.1.20");
    assert.equal(probeHostFor("2001:db8::1"), "2001:db8::1");
    assert.equal(probeHostFor("fe80::1%en0"), null);
  });

  it("probeService reaches a service bound to a specific address only", async (t) => {
    const iface = Object.values(networkInterfaces())
      .flat()
      .find((i) => i && i.family === "IPv4" && !i.internal);
    if (!iface) {
      t.skip("no non-loopback IPv4 interface on this machine");
      return;
    }
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, iface.address, resolve);
    });
    const port = server.address().port;
    try {
      // Default loopback probe must miss (nothing on 127.0.0.1:port)...
      assert.equal((await probeService(port, "/")).state, "unknown");
      // ...while probing the actual bind address finds the service.
      assert.equal(
        (await probeService(port, "/", iface.address)).state,
        "unauthenticated",
      );
    } finally {
      server.close();
    }
  });

  it("reports unknown on a closed port", async () => {
    const server = http.createServer((_req, res) => res.end("ok"));
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    await new Promise((resolve) => server.close(() => resolve()));
    assert.equal((await probeService(port, "/")).state, "unknown");
  });
});

describe("renderText", () => {
  it("contains the header and a counts line", () => {
    const entries = fixtureEntries();
    const out = renderText(entries);
    assert.match(out, /# lanleak/);
    assert.match(out, /\d+ listeners/);
    for (const e of entries) {
      assert.ok(
        out.includes(`${e.address}:${e.port}`),
        `expected ${e.address}:${e.port} in report`,
      );
    }
  });

  it("prints a fix line only for LAN-visible entries", () => {
    const entries = [
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "1",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
      },
      {
        app: "rapportd",
        address: "127.0.0.1",
        port: 50863,
        pid: "2",
        command: "rapportd",
        classification: "loopback-only",
        probe: "skipped",
      },
    ];
    const out = renderText(entries);
    const fixLines = out.split("\n").filter((l) => l.trim().startsWith("fix:"));
    assert.equal(fixLines.length, 1);
    assert.match(fixLines[0], /OLLAMA_HOST=127\.0\.0\.1/);
  });

  it("prints a loopback fix for databases", () => {
    const entries = [
      {
        app: "postgres",
        address: "0.0.0.0",
        port: 5432,
        pid: "9",
        command: "postgres",
        classification: "lan-visible",
        probe: "skipped",
      },
    ];
    const out = renderText(entries);
    const fixLines = out.split("\n").filter((l) => l.trim().startsWith("fix:"));
    assert.equal(fixLines.length, 1);
    assert.match(fixLines[0], /127\.0\.0\.1/);
  });
});

describe("renderJson", () => {
  it("produces parseable JSON with the same listener count", () => {
    const entries = fixtureEntries();
    const parsed = JSON.parse(renderJson(entries, VERSION));
    assert.equal(parsed.version, VERSION);
    assert.equal(parsed.listeners.length, entries.length);
    assert.equal(parsed.counts.total, entries.length);
    assert.equal(
      parsed.counts.lanVisible,
      entries.filter((e) => e.classification === "lan-visible").length,
    );
    assert.equal(parsed.counts.noAuth, 0);
  });

  it("counts only LAN-visible no-auth in counts.noAuth", () => {
    const entries = [
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "1",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
      },
      {
        app: "ollama",
        address: "127.0.0.1",
        port: 63635,
        pid: "1",
        command: "ollama",
        classification: "loopback-only",
        probe: "unauthenticated",
      },
    ];
    const parsed = JSON.parse(renderJson(entries, VERSION));
    assert.equal(parsed.counts.lanVisible, 1);
    assert.equal(parsed.counts.noAuth, 1);
  });
});

describe("parseWindowsListeners + parseListeners dispatch (Windows)", () => {
  function winFixture() {
    return readFileSync(
      join(repo, "tests", "fixtures", "get-nettcpconnection-win.txt"),
      "utf8",
    );
  }

  it("parses the Get-NetTCPConnection fixture", () => {
    const listeners = parseWindowsListeners(winFixture());
    assert.ok(listeners.length >= 6, `expected >= 6, got ${listeners.length}`);

    const ollama = listeners.find((l) => l.port === 11434);
    assert.ok(ollama);
    assert.equal(ollama.address, "127.0.0.1");
    assert.equal(ollama.pid, "1234");
    assert.equal(classify(ollama.address, ollama.port), "loopback-only");
    // Windows reports PIDs, not names — the port table must still identify it.
    assert.equal(fingerprint(ollama.command, ollama.port).app, "ollama");

    const pg = listeners.find((l) => l.port === 5432);
    assert.ok(pg);
    assert.equal(pg.address, "0.0.0.0");
    assert.equal(classify(pg.address, pg.port), "lan-visible");
    assert.equal(fingerprint(pg.command, pg.port).app, "postgres");

    const ssh = listeners.find((l) => l.port === 22);
    assert.ok(ssh);
    assert.equal(ssh.address, "::");
    assert.equal(classify(ssh.address, ssh.port), "lan-visible");

    const mapped = listeners.find((l) => l.port === 3000);
    assert.ok(mapped);
    assert.equal(classify(mapped.address, mapped.port), "loopback-only");
  });

  it("parseListeners routes the Windows format to the Windows parser", () => {
    const viaDispatch = parseListeners(winFixture());
    const direct = parseWindowsListeners(winFixture());
    assert.equal(viaDispatch.length, direct.length);
    assert.ok(viaDispatch.length >= 6);
  });

  it("skips invalid ports in Windows output", () => {
    const raw =
      "LocalAddress LocalPort OwningProcess\n" +
      "------------ --------- -------------\n" +
      "127.0.0.1 99999 1\n";
    assert.equal(parseWindowsListeners(raw).length, 0);
  });
});

describe("agent hook helpers", () => {
  const entry = (over) => ({
    app: "ollama",
    address: "*",
    port: 11434,
    pid: "1",
    command: "ollama",
    classification: "lan-visible",
    probe: "unauthenticated",
    ...over,
  });

  it("parseHookInput extracts tool_name and tolerates junk", () => {
    assert.deepEqual(parseHookInput('{"tool_name":"Bash"}'), {
      toolName: "Bash",
    });
    assert.deepEqual(parseHookInput("{}"), { toolName: "" });
    assert.equal(parseHookInput(""), null);
    assert.equal(parseHookInput("not json"), null);
  });

  it("isShellToolName gates shell-like tools; unknown audits", () => {
    assert.equal(isShellToolName("Bash"), true);
    assert.equal(isShellToolName("bash"), true);
    assert.equal(isShellToolName(""), true);
    assert.equal(isShellToolName("terminal_run"), true);
    assert.equal(isShellToolName("Read"), false);
    assert.equal(isShellToolName("Write"), false);
    assert.equal(isShellToolName("web_search"), false);
    // Cross-runtime shell spellings (Cursor/OpenCode/Codex variants)
    assert.equal(isShellToolName("run_command"), true);
    assert.equal(isShellToolName("cmd"), true);
    assert.equal(isShellToolName("powershell"), true);
    assert.equal(isShellToolName("shell_run"), true);
    assert.equal(isShellToolName("mcp__server__run_command"), true);
    assert.equal(isShellToolName("read_file"), false);
    assert.equal(isShellToolName("edit"), false);
  });

  it("hookDecision blocks only on NEW LAN-visible listeners", () => {
    const base = entry({});
    assert.equal(hookDecision([], []).blocked, false);
    assert.equal(hookDecision([base], [base]).blocked, false);
    assert.equal(
      hookDecision(
        [],
        [
          entry({
            app: "x",
            port: 3000,
            address: "127.0.0.1",
            classification: "loopback-only",
          }),
        ],
      ).blocked,
      false,
    );
    const decision = hookDecision([], [base]);
    assert.equal(decision.blocked, true);
    assert.equal(decision.fresh.length, 1);
    assert.match(decision.reason ?? "", /ollama/);
    assert.match(decision.reason ?? "", /127\.0\.0\.1/);
  });
});

describe("agent hook script (spawn)", () => {
  const hookPath = join(repo, "hooks", "lanleak-posttooluse.js");

  function runHook(state, input) {
    return execFileSync(process.execPath, [hookPath], {
      encoding: "utf8",
      input,
      timeout: 30000,
      env: { ...process.env, LANLEAK_HOOK_STATE: state },
    });
  }

  itIfCollector(
    "sets a baseline silently on first run, stays quiet with no diff",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "lanleak-hook-"));
      const state = join(dir, "baseline.json");
      try {
        const first = runHook(state, '{"tool_name":"Bash"}');
        assert.equal(first.trim(), "");
        assert.ok(existsSync(state), "baseline written on first run");
        const second = runHook(state, '{"tool_name":"Bash"}');
        assert.equal(second.trim(), "", "no diff against own baseline");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  itIfCollector("ignores non-shell tools without touching state", () => {
    const dir = mkdtempSync(join(tmpdir(), "lanleak-hook-"));
    const state = join(dir, "baseline.json");
    try {
      const out = runHook(state, '{"tool_name":"Read"}');
      assert.equal(out.trim(), "");
      assert.equal(existsSync(state), false, "no baseline for non-shell tools");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("interpretSelftest (kernel two-bind decisions)", () => {
  const probe = (over) => ({
    childBindOk: false,
    childBindRefused: false,
    childGotConnection: false,
    parentGotConnection: false,
    ...over,
  });

  it("hijackable when the second bind wins loopback delivery", () => {
    const v = interpretSelftest(
      probe({ childBindOk: true, childGotConnection: true }),
    );
    assert.equal(v.status, "hijackable");
    assert.match(v.detail, /CVE-2026-143532/);
  });

  it("hijackable takes precedence even if the parent also saw a connection", () => {
    const v = interpretSelftest(
      probe({
        childBindOk: true,
        childGotConnection: true,
        parentGotConnection: true,
      }),
    );
    assert.equal(v.status, "hijackable");
  });

  it("not-exploitable when the kernel refuses the second bind", () => {
    const v = interpretSelftest(probe({ childBindRefused: true }));
    assert.equal(v.status, "not-exploitable");
  });

  it("not-exploitable when traffic still reaches the wildcard listener", () => {
    const v = interpretSelftest(
      probe({ childBindOk: true, parentGotConnection: true }),
    );
    assert.equal(v.status, "not-exploitable");
  });

  it("inconclusive when neither socket accepts the test connection", () => {
    const v = interpretSelftest(probe({ childBindOk: true }));
    assert.equal(v.status, "inconclusive");
  });

  it("inconclusive when the probe child dies silently", () => {
    const v = interpretSelftest(probe({}));
    assert.equal(v.status, "inconclusive");
    assert.match(v.detail, /died/);
  });

  it("CLI selftest prints a verdict line and exits 0 on any platform", () => {
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "selftest"],
      { encoding: "utf8", timeout: 30000 },
    );
    assert.match(out, /selftest/);
    assert.match(out, /not applicable|hijackable|not-exploitable|inconclusive/);
  });
});

describe("firewall state (best-effort)", () => {
  it("parseFirewallState reads explicit on/off signals", () => {
    assert.equal(parseFirewallState("State = 2\n"), "on");
    assert.equal(parseFirewallState("State = 1\n"), "on");
    assert.equal(parseFirewallState("State = 0\n"), "off");
    assert.equal(parseFirewallState("Firewall is enabled.\n"), "on");
    assert.equal(parseFirewallState("Firewall is disabled.\n"), "off");
  });

  it("parseFirewallState stays unknown on anything unrecognized", () => {
    assert.equal(parseFirewallState(""), "unknown");
    assert.equal(parseFirewallState("State = \n"), "unknown");
    assert.equal(parseFirewallState("garbage output"), "unknown");
    assert.equal(parseFirewallState("total garbage 12345"), "unknown");
  });

  it("firewallState() never guesses: unknown off macOS, valid value on it", () => {
    const state = firewallState();
    assert.ok(
      ["on", "off", "unknown"].includes(state),
      `unexpected firewall state: ${state}`,
    );
    if (process.platform !== "darwin") {
      assert.equal(state, "unknown");
    }
  });

  it("renderText shows the firewall only when known", () => {
    const entries = fixtureEntries();
    assert.match(renderText(entries, "on"), /firewall: on/);
    assert.match(renderText(entries, "off"), /firewall: off/);
    assert.ok(
      !renderText(entries).includes("firewall:"),
      "unknown omits the line entirely",
    );
    assert.ok(
      !renderText(entries, "unknown").includes("firewall:"),
      "explicit unknown also omits the line",
    );
  });

  it("renderJson carries the firewall field (default unknown)", () => {
    const entries = fixtureEntries();
    assert.equal(
      JSON.parse(renderJson(entries, VERSION, "off")).firewall,
      "off",
    );
    assert.equal(JSON.parse(renderJson(entries, VERSION)).firewall, "unknown");
  });

  it("renderSarif carries the firewall in run properties", () => {
    const doc = JSON.parse(renderSarif(fixtureEntries(), VERSION, "on"));
    assert.equal(doc.runs[0].properties.firewall, "on");
    const fallback = JSON.parse(renderSarif(fixtureEntries(), VERSION));
    assert.equal(fallback.runs[0].properties.firewall, "unknown");
  });

  it("parseFirewallState reads system_profiler Mode lines as on", () => {
    // Shape captured live from `system_profiler SPFirewallDataType`.
    const sample = [
      "Firewall:",
      "",
      "    Firewall Settings:",
      "",
      "      Mode: Limit incoming connections to specific services and applications",
      "      Firewall Logging: No",
      "      Stealth Mode: No",
    ].join("\n");
    assert.equal(parseFirewallState(sample), "on");
  });

  it("parseFirewallState reads an explicit off state", () => {
    assert.equal(parseFirewallState("Firewall:\n\n    State: Off\n"), "off");
  });
});

describe("MCP server", () => {
  const fakeAudit = async () => ({
    entries: [
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "42",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
      },
    ],
    firewall: "on",
  });

  it("initialize negotiates a supported protocol version", async () => {
    const requested = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2024-11-05" },
      },
      fakeAudit,
    );
    assert.equal(requested.result.protocolVersion, "2024-11-05");
    assert.equal(requested.result.serverInfo.name, "lanleak");
    assert.equal(requested.result.serverInfo.version, VERSION);
    assert.ok("tools" in requested.result.capabilities);
    const fallback = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "initialize",
        params: { protocolVersion: "1999-01-01" },
      },
      fakeAudit,
    );
    assert.equal(fallback.result.protocolVersion, "2025-03-26");
  });

  it("tools/list exposes lanleak_audit and lanleak_selftest with object schemas", async () => {
    const res = await handleMcpRequest(
      { jsonrpc: "2.0", id: 3, method: "tools/list", params: {} },
      fakeAudit,
    );
    assert.equal(res.result.tools.length, 2);
    assert.equal(res.result.tools[0].name, "lanleak_audit");
    assert.equal(res.result.tools[0].inputSchema.type, "object");
    assert.equal(res.result.tools[1].name, "lanleak_selftest");
    assert.equal(res.result.tools[1].inputSchema.type, "object");
  });

  it("tools/call returns the existing JSON shape (text + structuredContent)", async () => {
    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "lanleak_audit", arguments: {} },
      },
      fakeAudit,
    );
    assert.equal(res.result.isError, false);
    const parsed = JSON.parse(res.result.content[0].text);
    assert.equal(parsed.version, VERSION);
    assert.equal(parsed.firewall, "on");
    assert.deepEqual(parsed.counts, { total: 1, lanVisible: 1, noAuth: 1 });
    assert.deepEqual(res.result.structuredContent.counts, parsed.counts);
  });

  it("unknown tool/method are protocol errors; notifications are silent", async () => {
    const badTool = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "nope", arguments: {} },
      },
      fakeAudit,
    );
    assert.equal(badTool.error.code, -32602);
    const badMethod = await handleMcpRequest(
      { jsonrpc: "2.0", id: 7, method: "bogus/method" },
      fakeAudit,
    );
    assert.equal(badMethod.id, 7);
    assert.equal(badMethod.error.code, -32601);
    const notif = await handleMcpRequest(
      { jsonrpc: "2.0", method: "notifications/initialized" },
      fakeAudit,
    );
    assert.equal(notif, null);
  });

  it("malformed lines get a parse error", async () => {
    const line = await handleMcpLine("not json", fakeAudit);
    const parsed = JSON.parse(line);
    assert.equal(parsed.id, null);
    assert.equal(parsed.error.code, -32700);
  });

  it("tools/call lanleak_selftest returns the verdict as structured JSON", async () => {
    const fakeSelftest = async () => ({
      applicable: true,
      verdict: { status: "not-exploitable", detail: "fake detail" },
    });
    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: { name: "lanleak_selftest", arguments: {} },
      },
      fakeAudit,
      fakeSelftest,
    );
    assert.equal(res.result.isError, false);
    const parsed = JSON.parse(res.result.content[0].text);
    assert.equal(parsed.applicable, true);
    assert.equal(parsed.verdict.status, "not-exploitable");
    assert.deepEqual(res.result.structuredContent, parsed);
  });

  it("tools/call lanleak_selftest reports off-Linux honestly (not an error)", async () => {
    const fakeSelftest = async () => ({
      applicable: false,
      reason: "fake reason (darwin)",
    });
    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "lanleak_selftest", arguments: {} },
      },
      fakeAudit,
      fakeSelftest,
    );
    assert.equal(res.result.isError, false);
    const parsed = JSON.parse(res.result.content[0].text);
    assert.equal(parsed.applicable, false);
    assert.match(parsed.reason, /darwin/);
  });

  it("tools/call lanleak_selftest surfaces probe failures as tool errors", async () => {
    const fakeSelftest = async () => {
      throw new Error("spawn exploded");
    };
    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "lanleak_selftest", arguments: {} },
      },
      fakeAudit,
      fakeSelftest,
    );
    assert.equal(res.result.isError, true);
    assert.match(res.result.content[0].text, /selftest failed/);
    assert.match(res.result.content[0].text, /spawn exploded/);
  });

  it("spawned server answers initialize/tools/list/tools/call over stdio", () => {
    const input =
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "test", version: "0" },
          },
        }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/list",
          params: {},
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "lanleak_audit", arguments: {} },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "lanleak_selftest", arguments: {} },
        }),
      ].join("\n") + "\n";
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "mcp"],
      { encoding: "utf8", input, timeout: 60000 },
    );
    const lines = out.split("\n").filter((l) => l.trim());
    assert.equal(lines.length, 4, "notification must stay silent");
    const responses = lines.map((l) => JSON.parse(l));
    assert.deepEqual(
      responses.map((r) => r.id),
      [1, 2, 3, 4],
    );
    assert.equal(responses[0].result.serverInfo.name, "lanleak");
    assert.equal(responses[1].result.tools.length, 2);
    assert.equal(responses[1].result.tools[0].name, "lanleak_audit");
    assert.equal(responses[1].result.tools[1].name, "lanleak_selftest");
    const audit = JSON.parse(responses[2].result.content[0].text);
    assert.equal(typeof audit.counts.total, "number");
    assert.ok("firewall" in audit);
    const selftest = JSON.parse(responses[3].result.content[0].text);
    assert.equal(typeof selftest.applicable, "boolean");
    if (selftest.applicable) {
      assert.ok(
        ["hijackable", "not-exploitable", "inconclusive"].includes(
          selftest.verdict.status,
        ),
      );
    } else {
      assert.equal(typeof selftest.reason, "string");
    }
  });

  it("client disconnect mid-response does not crash the server", async () => {
    const child = spawn(process.execPath, [
      join(repo, "src", "lanleak.js"),
      "mcp",
    ]);
    const exit = new Promise((resolve) => child.on("exit", resolve));
    child.stdout.on("error", () => {});
    child.stderr.on("error", () => {});
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "lanleak_audit", arguments: {} },
      }) + "\n",
    );
    // Vanish while the (slow) audit is still running: the server's next
    // stdout write hits a dead pipe and must exit cleanly, not crash.
    child.stdout.destroy();
    child.stdin.end();
    const code = await exit;
    assert.equal(code, 0, "server must exit cleanly when the client vanishes");
  });
});

describe("ignore list", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  it("parseIgnorePatterns parses app, app:port, :port; skips comments/junk", () => {
    const patterns = parseIgnorePatterns(
      "# comment\n\nrapportd\nAirPlay:5000\n:22\nbadline:99999\nx:*\n",
    );
    assert.deepEqual(patterns, [
      { name: "rapportd", port: null },
      { name: "airplay", port: 5000 },
      { name: "", port: 22 },
      { name: "x", port: null },
    ]);
  });

  it("applyIgnoreList filters by app (case-insensitive), port, and command", () => {
    const entries = [
      entry({ app: "rapportd", command: "rapportd", port: 50863 }),
      entry({ app: "airplay", command: "airplay", port: 5000 }),
      entry({
        app: "ollama",
        command: "ollama",
        port: 11434,
        probe: "unauthenticated",
      }),
    ];
    const byName = applyIgnoreList(entries, [{ name: "RAPPORTD", port: null }]);
    assert.deepEqual(
      byName.map((e) => e.app),
      ["airplay", "ollama"],
    );
    const byPort = applyIgnoreList(entries, [{ name: "", port: 5000 }]);
    assert.deepEqual(
      byPort.map((e) => e.app),
      ["rapportd", "ollama"],
    );
    const wrongPort = applyIgnoreList(entries, [
      { name: "airplay", port: 7000 },
    ]);
    assert.equal(wrongPort.length, 3, "wrong port must not match");
    assert.equal(applyIgnoreList(entries, []).length, 3);
    assert.equal(applyIgnoreList(entries, null).length, 3);
  });

  it("CLI --ignore hides matching listeners from the report", () => {
    const dir = mkdtempSync(join(tmpdir(), "lanleak-ignore-"));
    const ignoreFile = join(dir, "ignore.txt");
    try {
      writeFileSync(ignoreFile, "rapportd\n");
      const out = execFileSync(
        process.execPath,
        [join(repo, "src", "lanleak.js"), "--ignore", ignoreFile],
        { encoding: "utf8", timeout: 30000 },
      );
      assert.ok(!out.includes("rapportd"), "rapportd filtered out");
      assert.match(out, /listeners \|/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("snapshot diff", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  it("diffSnapshots reports added/removed/changed LAN-visible keys only", () => {
    const before = [
      entry({ app: "ollama", port: 11434, probe: "unauthenticated" }),
      entry({ app: "staleapp", port: 9999 }),
      entry({
        app: "localthing",
        port: 3000,
        classification: "loopback-only",
        address: "127.0.0.1",
      }),
    ];
    const after = [
      entry({ app: "ollama", port: 11434, probe: "auth-required" }),
      entry({ app: "newapp", port: 8080 }),
      entry({
        app: "localthing",
        port: 3000,
        classification: "loopback-only",
        address: "127.0.0.1",
        probe: "unauthenticated",
      }),
    ];
    const diff = diffSnapshots(before, after);
    assert.deepEqual(
      diff.added.map((e) => e.app),
      ["newapp"],
    );
    assert.deepEqual(
      diff.removed.map((e) => e.app),
      ["staleapp"],
    );
    assert.equal(diff.changed.length, 1);
    assert.equal(diff.changed[0].key, "ollama:11434");
    assert.equal(diff.changed[0].before.probe, "unauthenticated");
    assert.equal(diff.changed[0].after.probe, "auth-required");
  });

  it("renderDiffText always prints all three sections", () => {
    const text = renderDiffText({ added: [], removed: [], changed: [] });
    assert.match(text, /ADDED \(0\)/);
    assert.match(text, /REMOVED \(0\)/);
    assert.match(text, /CHANGED \(0\)/);
    assert.match(text, /\+0 added/);
  });

  itIfCollector("CLI snapshot writes a reusable JSON snapshot file", () => {
    const dir = mkdtempSync(join(tmpdir(), "lanleak-snap-"));
    const snap = join(dir, "snap.json");
    try {
      const out = execFileSync(
        process.execPath,
        [join(repo, "src", "lanleak.js"), "snapshot", snap],
        { encoding: "utf8", timeout: 30000 },
      );
      assert.match(out, /snapshot: saved/);
      const parsed = JSON.parse(readFileSync(snap, "utf8"));
      assert.ok(Array.isArray(parsed.listeners));
      assert.equal(typeof parsed.counts.total, "number");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  itIfCollector("CLI diff reports removals against a saved snapshot", () => {
    const dir = mkdtempSync(join(tmpdir(), "lanleak-snap-"));
    const snap = join(dir, "snap.json");
    try {
      writeFileSync(
        snap,
        JSON.stringify({
          version: VERSION,
          firewall: "on",
          listeners: [
            {
              app: "staleapp",
              address: "*",
              port: 9999,
              pid: "7",
              command: "staleapp",
              classification: "lan-visible",
              probe: "skipped",
            },
          ],
          counts: { total: 1, lanVisible: 1, noAuth: 0 },
        }),
      );
      const out = execFileSync(
        process.execPath,
        [join(repo, "src", "lanleak.js"), "diff", snap],
        { encoding: "utf8", timeout: 30000 },
      );
      assert.match(out, /ADDED/);
      assert.match(out, /REMOVED/);
      assert.match(out, /staleapp/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("docker enrichment", () => {
  function dockerFixture() {
    return readFileSync(
      join(repo, "tests", "fixtures", "docker-ps.txt"),
      "utf8",
    );
  }

  it("parseDockerPorts parses published TCP mappings, skips UDP/unpublished", () => {
    const mappings = parseDockerPorts(dockerFixture());
    // fake-ollama x2 (v4+v6), db-1, web x2, range-svc = 6; cache (no arrow)
    // and dns (udp) contribute nothing.
    assert.equal(mappings.length, 6);
    const fake = mappings.find((m) => m.container === "fake-ollama");
    assert.ok(fake);
    assert.equal(fake.hostPort, 18099);
    assert.equal(fake.containerPort, 11434);
    const db = mappings.find((m) => m.container === "db-1");
    assert.ok(db);
    assert.equal(db.hostPort, 5433);
    assert.equal(db.containerPort, 5432);
    const range = mappings.find((m) => m.container === "range-svc");
    assert.ok(range);
    assert.equal(range.hostPort, 9000);
    assert.equal(
      mappings.some((m) => m.container === "dns"),
      false,
    );
    assert.equal(
      mappings.some((m) => m.container === "cache"),
      false,
    );
  });

  it("applyDockerEnrichment labels by host port; no mappings = untouched", () => {
    const entry = (over) => ({
      app: "x",
      address: "*",
      port: 1000,
      pid: "1",
      command: "x",
      classification: "lan-visible",
      probe: "skipped",
      ...over,
    });
    const entries = [
      entry({ app: "ollama", port: 18099 }),
      entry({ app: "other", port: 3000 }),
    ];
    const enriched = applyDockerEnrichment(
      entries,
      parseDockerPorts(dockerFixture()),
    );
    assert.equal(enriched[0].container, "fake-ollama");
    assert.equal(enriched[1].container, undefined);
    const untouched = applyDockerEnrichment(entries, []);
    assert.deepEqual(untouched, entries);
  });

  it("renderers surface the container only when present", () => {
    const withContainer = [
      {
        app: "ollama",
        address: "*",
        port: 18099,
        pid: "9",
        command: "docker",
        classification: "lan-visible",
        probe: "unauthenticated",
        container: "fake-ollama",
      },
    ];
    const parsed = JSON.parse(renderJson(withContainer, VERSION));
    assert.equal(parsed.listeners[0].container, "fake-ollama");
    const plain = JSON.parse(renderJson(fixtureEntries(), VERSION));
    assert.ok(
      plain.listeners.every((l) => !("container" in l)),
      "no container key when unenriched",
    );
    assert.match(renderText(withContainer), /container:fake-ollama/);
  });
});

describe("renderPrometheus", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  it("emits per-classification totals and the no-auth gauge", () => {
    const out = renderPrometheus(
      [
        entry({ app: "ollama", port: 11434, probe: "unauthenticated" }),
        entry({ app: "jupyter", port: 8888, probe: "auth-required" }),
        entry({
          app: "local",
          address: "127.0.0.1",
          port: 3000,
          classification: "loopback-only",
          probe: "unauthenticated",
        }),
      ],
      VERSION,
      "on",
    );
    assert.match(
      out,
      /lanleak_listeners_total\{classification="lan-visible"\} 2/,
    );
    assert.match(
      out,
      /lanleak_listeners_total\{classification="loopback-only"\} 1/,
    );
    assert.match(out, /lanleak_listeners_total\{classification="unknown"\} 0/);
    assert.match(out, /^lanleak_noauth_exposures 1$/m);
    assert.match(out, /^lanleak_firewall_on 1$/m);
    assert.match(
      out,
      /lanleak_listener_info\{app="ollama",address="\*",port="11434",classification="lan-visible",probe="unauthenticated"\} 1/,
    );
  });

  it("omits the firewall series when unknown; escapes label values", () => {
    const out = renderPrometheus(
      [
        entry({
          app: 'we"ird\\app',
          classification: "unknown",
          probe: "responds",
        }),
      ],
      VERSION,
    );
    assert.ok(!/^lanleak_firewall_on [01]$/m.test(out));
    assert.match(out, /app="we\\"ird\\\\app"/);
  });

  itIfCollector("CLI --prometheus prints exposition metrics", () => {
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "--prometheus"],
      { encoding: "utf8", timeout: 30000 },
    );
    assert.match(
      out,
      /lanleak_listeners_total\{classification="lan-visible"\}/,
    );
    assert.match(out, /lanleak_noauth_exposures/);
  });
});

describe("service checks", () => {
  it("evaluateChecks maps ollama probe outcomes to fail/pass/unknown with evidence", () => {
    const fail = evaluateChecks({
      app: "ollama",
      probe: "unauthenticated",
      probeHost: "127.0.0.1",
      port: 11434,
    });
    assert.equal(fail.length, 1);
    assert.equal(fail[0].id, "ollama-noauth");
    assert.equal(fail[0].service, "ollama");
    assert.equal(fail[0].result, "fail");
    assert.match(fail[0].evidence, /GET \/api\/tags answered 2xx/);
    assert.match(fail[0].limitations, /Only GET \/api\/tags was probed/);
    const pass = evaluateChecks({
      app: "ollama",
      probe: "auth-required",
      probeHost: "192.168.1.5",
      port: 11434,
    });
    assert.equal(pass[0].result, "pass");
    assert.match(pass[0].evidence, /192\.168\.1\.5:11434/);
    const unknown = evaluateChecks({
      app: "ollama",
      probe: "skipped",
      probeHost: null,
      port: 11434,
    });
    assert.equal(unknown[0].result, "unknown");
    assert.deepEqual(
      evaluateChecks({
        app: "jupyter",
        probe: "unauthenticated",
        probeHost: "127.0.0.1",
        port: 8888,
      }),
      [],
    );
    assert.deepEqual(
      evaluateChecks({
        app: "comfyui",
        probe: "unauthenticated",
        probeHost: "127.0.0.1",
        port: 8188,
      }),
      [],
    );
  });

  it("renderText prints findings; renderJson carries checks only when present", () => {
    const withCheck = [
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "42",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
        checks: evaluateChecks({
          app: "ollama",
          probe: "unauthenticated",
          probeHost: "127.0.0.1",
          port: 11434,
        }),
      },
    ];
    const text = renderText(withCheck);
    assert.match(text, /finding: ollama-noauth FAIL/);
    assert.match(text, /limitations:/);
    const parsed = JSON.parse(renderJson(withCheck, VERSION));
    assert.equal(parsed.listeners[0].checks[0].result, "fail");
    const plain = JSON.parse(renderJson(fixtureEntries(), VERSION));
    assert.ok(
      plain.listeners.every((l) => !("checks" in l)),
      "no checks key when unenriched",
    );
  });

  itIfCollector(
    "CLI audit attaches ollama checks when a probed ollama is present",
    () => {
      const out = execFileSync(
        process.execPath,
        [join(repo, "src", "lanleak.js"), "--json"],
        { encoding: "utf8", timeout: 30000 },
      );
      const parsed = JSON.parse(out);
      for (const l of parsed.listeners) {
        if (l.app === "ollama" && l.probe === "unauthenticated") {
          assert.equal(l.checks?.[0]?.id, "ollama-noauth");
          assert.equal(l.checks?.[0]?.result, "fail");
        }
      }
    },
  );
});

describe("probe vocabulary + remediation", () => {
  it("statusToProbe separates a response from an authentication verdict", () => {
    assert.equal(statusToProbe(200, "application/json"), "unauthenticated");
    assert.equal(statusToProbe(204, "application/json"), "unauthenticated");
    assert.equal(statusToProbe(200), "responds");
    assert.equal(statusToProbe(401), "auth-required");
    assert.equal(statusToProbe(403), "auth-required");
    assert.equal(statusToProbe(302), "responds");
    assert.equal(statusToProbe(404), "responds");
    assert.equal(statusToProbe(500), "responds");
    assert.equal(statusToProbe(null), "unknown");
  });

  it("a 2xx that is not JSON is never called an exposure", () => {
    // A login page or UI served with HTTP 200 is not an API answer.
    assert.equal(statusToProbe(200, "application/json"), "unauthenticated");
    assert.equal(statusToProbe(200, "text/html; charset=utf-8"), "responds");
    assert.equal(statusToProbe(200, "text/plain"), "responds");
    assert.equal(statusToProbe(200, ""), "responds");
  });

  it("a 200 login page is reported as responds, with the reason", async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><body>Login</body></html>");
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    try {
      const result = await probeService(server.address().port, "/");
      assert.equal(result.state, "responds");
      assert.match(result.reason, /not an API answer/);
    } finally {
      server.close();
    }
  });

  it("by-design services match on the process name, not any substring", () => {
    // A user's own project named "airplay-demo" is not Apple's AirPlay.
    assert.equal(
      remediationFor("python /home/me/airplay-demo/server.py", "*").kind,
      "fix",
    );
    assert.equal(remediationFor("rapportd", "*").kind, "note");
    assert.equal(remediationFor("/usr/libexec/rapportd", "*").kind, "note");
  });

  it("agent tooling advice wins over the generic node advice", () => {
    const r = remediationFor("node /Users/me/opencode/server.js", "*");
    assert.equal(r.kind, "fix");
    assert.match(r.text, /intentional/);
  });

  it("the hook never tells a by-design service to bind loopback", () => {
    const entry = (over) => ({
      app: "rapportd",
      address: "*",
      port: 50863,
      pid: "1",
      command: "rapportd",
      classification: "lan-visible",
      probe: "skipped",
      ...over,
    });
    const note = hookDecision([], [entry({})]);
    assert.equal(note.blocked, true);
    assert.match(note.reason, /note: macOS Continuity/);
    assert.doesNotMatch(note.reason, /Bind to 127\.0\.0\.1/);
    const ollama = hookDecision(
      [],
      [
        entry({
          app: "ollama",
          command: "ollama",
          port: 11434,
          probe: "unauthenticated",
        }),
      ],
    );
    assert.match(ollama.reason, /Bind to 127\.0\.0\.1/);
  });

  it("only a credential-free answer is labelled an exposure", () => {
    assert.equal(exposureLabel({ probe: "unauthenticated" }), "NEW EXPOSURE");
    for (const state of ["auth-required", "responds", "unknown", "skipped"]) {
      assert.equal(exposureLabel({ probe: state }), "NEW LAN LISTENER");
    }
  });

  it("the legend does not overstate what a bind address proves", () => {
    const entries = [
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "1",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
      },
    ];
    const out = renderText(entries);
    assert.match(out, /unless a firewall, VLAN, or client isolation blocks it/);
    const parsed = JSON.parse(renderJson(entries, "0.0.0"));
    assert.match(
      parsed.legend.classification["lan-visible"],
      /unless a firewall, VLAN, or client isolation blocks it/,
    );
    assert.equal(
      typeof parsed.legend.classification.unknown,
      "string",
      "classify() can emit unknown, so the legend must define it",
    );
  });

  it("remediation is service-specific and never blames by-design services", () => {
    const ollama = remediationFor("ollama", "*");
    assert.equal(ollama.kind, "fix");
    assert.match(ollama.text, /OLLAMA_HOST=127\.0\.0\.1/);
    const rapportd = remediationFor("rapportd", "*");
    assert.equal(rapportd.kind, "note");
    assert.match(rapportd.text, /Continuity/);
    assert.equal(remediationFor("airplay", "*").kind, "note");
    const opencode = remediationFor("opencode", "*");
    assert.equal(opencode.kind, "fix");
    assert.match(opencode.text, /intentional/);
    const unknown = remediationFor("some-random-server", "*");
    assert.equal(unknown.kind, "fix");
    assert.match(unknown.text, /if LAN access is not intentional/);
    // A known service matched inside a longer command line still resolves.
    assert.equal(remediationFor("ollama serve", "*").kind, "fix");
  });

  it("text output explains the vocabulary and does not repeat identical advice", () => {
    const entries = [
      {
        app: "rapportd",
        address: "*",
        port: 1,
        pid: "1",
        command: "rapportd",
        classification: "lan-visible",
        probe: "skipped",
        probeReason: "no known probe path for rapportd",
      },
      {
        app: "rapportd",
        address: "*",
        port: 2,
        pid: "1",
        command: "rapportd",
        classification: "lan-visible",
        probe: "skipped",
        probeReason: "no known probe path for rapportd",
      },
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "2",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
      },
    ];
    const out = renderText(entries);
    assert.match(
      out,
      /loopback-only = bound to loopback, reachable only from this machine/,
    );
    assert.match(out, /probe states: unauthenticated/);
    assert.match(out, /note: rapportd — macOS Continuity/);
    assert.match(out, /fix: ollama — set OLLAMA_HOST=127\.0\.0\.1/);
    assert.match(out, /probe: skipped \(no known probe path for rapportd\)/);
    assert.equal(
      out.split("note: rapportd").length - 1,
      1,
      "identical advice must not repeat",
    );
  });

  it("JSON carries the legend, remediation, and probe reasons", () => {
    const entries = [
      {
        app: "ollama",
        address: "*",
        port: 11434,
        pid: "2",
        command: "ollama",
        classification: "lan-visible",
        probe: "unauthenticated",
      },
      {
        app: "weird",
        address: "*",
        port: 9999,
        pid: "3",
        command: "weird",
        classification: "lan-visible",
        probe: "skipped",
        probeReason: "no known probe path for weird",
      },
    ];
    const parsed = JSON.parse(renderJson(entries, "0.0.0"));
    assert.match(parsed.legend.probe.unauthenticated, /2xx/);
    assert.match(
      parsed.legend.classification["lan-visible"],
      /unless a firewall, VLAN, or client isolation blocks it/,
    );
    assert.equal(parsed.listeners[0].remediation.kind, "fix");
    assert.match(parsed.listeners[0].remediation.text, /OLLAMA_HOST/);
    assert.equal(
      parsed.listeners[1].probeReason,
      "no known probe path for weird",
    );
  });

  itIfCollector(
    "live CLI uses the new vocabulary and explains skipped probes",
    () => {
      const out = execFileSync(
        process.execPath,
        [join(repo, "src", "lanleak.js"), "--json"],
        { encoding: "utf8", timeout: 60000 },
      );
      const parsed = JSON.parse(out);
      const states = [
        "unauthenticated",
        "auth-required",
        "responds",
        "unknown",
        "skipped",
      ];
      for (const l of parsed.listeners) {
        assert.ok(
          states.includes(l.probe),
          `unexpected probe state ${l.probe}`,
        );
        if (l.probe === "skipped") {
          assert.equal(typeof l.probeReason, "string");
          assert.ok(l.probeReason.length > 0);
        }
        if (l.classification === "lan-visible") {
          assert.ok(["fix", "note"].includes(l.remediation.kind));
          assert.equal(typeof l.remediation.text, "string");
        }
      }
    },
  );
});

describe("baseline policy", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  const mixed = [
    entry({ app: "ollama", port: 11434, probe: "unauthenticated" }),
    entry({ app: "jupyter", port: 8888, probe: "auth-required" }),
    entry({
      app: "localthing",
      address: "127.0.0.1",
      port: 3000,
      classification: "loopback-only",
      probe: "unauthenticated",
    }),
  ];

  it("evaluatePolicy: empty allow-list violates every LAN-visible listener", () => {
    const v = evaluatePolicy(mixed, []);
    assert.equal(v.lanVisibleCount, 2);
    assert.equal(v.allowedCount, 0);
    assert.deepEqual(
      v.violations.map((e) => e.app),
      ["ollama", "jupyter"],
    );
  });

  it("evaluatePolicy: allow patterns permit matches; loopback never violates", () => {
    const byApp = evaluatePolicy(mixed, [{ name: "ollama", port: null }]);
    assert.deepEqual(
      byApp.violations.map((e) => e.app),
      ["jupyter"],
    );
    assert.equal(byApp.allowedCount, 1);
    const byPort = evaluatePolicy(mixed, [{ name: "", port: 8888 }]);
    assert.deepEqual(
      byPort.violations.map((e) => e.app),
      ["ollama"],
    );
    const allowAll = evaluatePolicy(mixed, [
      { name: "ollama", port: null },
      { name: "jupyter", port: null },
    ]);
    assert.equal(allowAll.violations.length, 0);
    assert.equal(allowAll.allowedCount, 2);
  });

  it("renderers surface the policy verdict only when a policy is given", () => {
    const policy = evaluatePolicy(mixed, [{ name: "ollama", port: null }]);
    const text = renderText(mixed, "unknown", policy);
    assert.match(text, /policy: 1 violation\(s\) of 2 LAN-visible/);
    assert.match(text, /VIOLATION jupyter/);
    assert.ok(!renderText(mixed, "unknown").includes("policy:"));
    const parsed = JSON.parse(renderJson(mixed, VERSION, "unknown", policy));
    assert.equal(parsed.policy.violations.length, 1);
    assert.equal(parsed.policy.violations[0].app, "jupyter");
    const plain = JSON.parse(renderJson(mixed, VERSION, "unknown"));
    assert.ok(!("policy" in plain));
  });

  itIfCollector(
    "CLI --policy exits 1 when violations exist, 0 when satisfied",
    () => {
      const dir = mkdtempSync(join(tmpdir(), "lanleak-policy-"));
      const policyFile = join(dir, "policy.txt");
      try {
        writeFileSync(policyFile, "# allow nothing\n");
        const bin = join(repo, "src", "lanleak.js");
        const denied = spawnSync(
          process.execPath,
          [bin, "--json", "--policy", policyFile],
          { encoding: "utf8", timeout: 30000 },
        );
        const parsed = JSON.parse(denied.stdout);
        assert.ok(parsed.policy, "policy verdict present in JSON");
        assert.equal(parsed.policy.violations.length, parsed.counts.lanVisible);
        assert.equal(denied.status, parsed.counts.lanVisible > 0 ? 1 : 0);
        for (const v of parsed.policy.violations) {
          assert.equal(v.classification, "lan-visible");
        }
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );
});

describe("host-header check", () => {
  it("evaluateHostCheck maps legit/foreign outcomes", () => {
    const base = {
      foreignHost: "lanleak-host-check-x.invalid",
      target: "127.0.0.1:8188",
    };
    assert.equal(
      evaluateHostCheck({
        legitProbe: "unauthenticated",
        foreignStatus: 200,
        ...base,
      }).result,
      "accepted",
    );
    assert.equal(
      evaluateHostCheck({
        legitProbe: "unauthenticated",
        foreignStatus: 421,
        ...base,
      }).result,
      "rejected",
    );
    assert.equal(
      evaluateHostCheck({
        legitProbe: "unauthenticated",
        foreignStatus: null,
        ...base,
      }).result,
      "inconclusive",
    );
    assert.equal(
      evaluateHostCheck({
        legitProbe: "auth-required",
        foreignStatus: 200,
        ...base,
      }).result,
      "inconclusive",
    );
  });

  it("probeWithHostHeader distinguishes strict-host from any-host services", async () => {
    const strict = http.createServer((req, res) => {
      const host = req.headers.host || "";
      if (host.startsWith("127.0.0.1") || host.startsWith("localhost")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{}");
      } else {
        res.writeHead(421);
        res.end("misdirected");
      }
    });
    const lax = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });
    await Promise.all([
      new Promise((r) => strict.listen(0, "127.0.0.1", r)),
      new Promise((r) => lax.listen(0, "127.0.0.1", r)),
    ]);
    try {
      const sp = strict.address().port;
      const lp = lax.address().port;
      assert.equal((await probeService(sp, "/")).state, "unauthenticated");
      assert.equal(
        await probeWithHostHeader(
          sp,
          "/",
          "127.0.0.1",
          "lanleak-host-check-x.invalid",
        ),
        421,
      );
      assert.equal(
        await probeWithHostHeader(
          lp,
          "/",
          "127.0.0.1",
          "lanleak-host-check-x.invalid",
        ),
        200,
      );
    } finally {
      strict.close();
      lax.close();
    }
  });

  itIfCollector(
    "CLI --check-host-header attaches hostCheck to probed services",
    () => {
      const out = execFileSync(
        process.execPath,
        [join(repo, "src", "lanleak.js"), "--json", "--check-host-header"],
        { encoding: "utf8", timeout: 60000 },
      );
      const parsed = JSON.parse(out);
      for (const l of parsed.listeners) {
        if (!("hostCheck" in l)) continue;
        assert.ok(
          ["accepted", "rejected", "inconclusive"].includes(l.hostCheck.result),
        );
        assert.equal(l.probe, "unauthenticated");
      }
    },
  );
});

describe("interface attribution", () => {
  it("parses macOS ifconfig output (lo0/en0, IPv4+IPv6)", () => {
    const raw = readFileSync(
      join(repo, "tests", "fixtures", "ifconfig-macos.txt"),
      "utf8",
    );
    const map = parseInterfaceAddrs(raw);
    assert.equal(map["127.0.0.1"], "lo0");
    assert.equal(map["::1"], "lo0");
    assert.equal(map["192.168.1.20"], "en0");
    assert.equal(map["fe80::c85:90ff:fe12:3456%en0"], "en0");
  });

  it("parses Linux ip -o addr output (lo/eth0/docker0)", () => {
    const raw = readFileSync(
      join(repo, "tests", "fixtures", "ip-addr-linux.txt"),
      "utf8",
    );
    const map = parseInterfaceAddrs(raw);
    assert.equal(map["127.0.0.1"], "lo");
    assert.equal(map["::1"], "lo");
    assert.equal(map["192.168.1.20"], "eth0");
    assert.equal(map["172.17.0.1"], "docker0");
    assert.equal(map["fe80::c85:90ff:fe12:3456"], "eth0");
  });

  it("applyInterfaceEnrichment attaches only matching addresses", () => {
    const map = { "127.0.0.1": "lo0", "192.168.1.20": "en0" };
    const entries = [
      { address: "127.0.0.1", port: 1 },
      { address: "192.168.1.20", port: 2 },
      { address: "10.9.8.7", port: 3 },
    ];
    const out = applyInterfaceEnrichment(entries, map);
    assert.equal(out[0].interface, "lo0");
    assert.equal(out[1].interface, "en0");
    assert.equal(out[2].interface, undefined);
    // Empty map is a no-op and returns the original array.
    assert.equal(applyInterfaceEnrichment(entries, {}), entries);
  });

  itIfCollector("CLI attaches interface attribution to matching binds", () => {
    const cmd = process.platform === "darwin" ? "ifconfig" : "ip -o addr";
    const map = parseInterfaceAddrs(
      execSync(cmd, { encoding: "utf8", timeout: 3000 }),
    );
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "--json"],
      { encoding: "utf8", timeout: 60000 },
    );
    const parsed = JSON.parse(out);
    let attributed = 0;
    for (const l of parsed.listeners) {
      if ("interface" in l) {
        attributed += 1;
        assert.equal(typeof l.interface, "string");
        assert.ok(l.interface.length > 0);
        if (map[l.address]) assert.equal(l.interface, map[l.address]);
      }
    }
    // This machine has at least one listener on an address we can attribute.
    assert.ok(attributed > 0, "expected at least one attributed listener");
  });
});

describe("renderCard", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  it("shows counts only — no addresses, ports, or app names", () => {
    const entries = [
      entry({
        app: "ollama",
        address: "192.168.1.10",
        port: 11434,
        probe: "unauthenticated",
      }),
      entry({ app: "rapportd", address: "*", port: 50863 }),
      entry({
        app: "localthing",
        address: "127.0.0.1",
        port: 3000,
        classification: "loopback-only",
      }),
    ];
    const svg = renderCard(entries, VERSION);
    assert.match(svg, /<svg/);
    assert.match(svg, /LISTENERS/);
    assert.match(svg, /LAN-VISIBLE/);
    assert.ok(svg.includes(">3<"), "total=3 shown");
    assert.ok(svg.includes(">2<"), "lan-visible=2 shown");
    assert.ok(svg.includes(">1<"), "no-auth=1 shown");
    assert.ok(!svg.includes("192.168"), "no address leaked");
    assert.ok(!svg.includes("ollama"), "no app name leaked");
    assert.ok(!svg.includes("11434"), "no port leaked");
    assert.ok(!svg.includes("50863"), "no port leaked");
    assert.ok(svg.includes(VERSION), "version shown");
  });

  it("colors a clean audit green", () => {
    const svg = renderCard(
      [entry({ classification: "loopback-only", address: "127.0.0.1" })],
      VERSION,
    );
    assert.ok(svg.includes("#4ade80"), "green present");
    assert.ok(!svg.includes("#f87171"), "no red when nothing is exposed");
  });
});

describe("renderSarif", () => {
  const entry = (over) => ({
    app: "x",
    address: "*",
    port: 1000,
    pid: "1",
    command: "x",
    classification: "lan-visible",
    probe: "skipped",
    ...over,
  });

  it("produces a valid SARIF 2.1.0 document with consistent counts", () => {
    const entries = [
      entry({
        app: "ollama",
        command: "ollama",
        address: "*",
        port: 11434,
        pid: "42",
        probe: "unauthenticated",
      }),
      entry({
        app: "comfyui",
        command: "comfyui",
        address: "0.0.0.0",
        port: 8188,
        pid: "43",
        probe: "auth-required",
      }),
      entry({
        app: "ollama",
        command: "ollama",
        address: "127.0.0.1",
        port: 63635,
        pid: "42",
        classification: "loopback-only",
        probe: "unauthenticated",
      }),
    ];
    const doc = JSON.parse(renderSarif(entries, VERSION));
    assert.equal(doc.version, "2.1.0");
    assert.match(doc.$schema, /sarif-2\.1\.0/);
    assert.equal(doc.runs.length, 1);
    const driver = doc.runs[0].tool.driver;
    assert.equal(driver.name, "lanleak");
    assert.equal(driver.version, VERSION);
    const ruleIds = driver.rules.map((r) => r.id);
    assert.deepEqual(ruleIds.sort(), ["LAN-001", "LAN-002"]);

    const results = doc.runs[0].results;
    // Counts consistent: only LAN-visible entries become results —
    // 1 error (LAN-001, no-auth) + 1 warning (LAN-002). Loopback: none.
    assert.equal(results.length, 2);
    assert.equal(results.filter((r) => r.level === "error").length, 1);
    assert.equal(results.filter((r) => r.level === "warning").length, 1);
    const exposed = results.find((r) => r.ruleId === "LAN-001");
    assert.ok(exposed);
    assert.match(exposed.message.text, /OLLAMA_HOST=127\.0\.0\.1/);
    assert.equal(exposed.properties.port, 11434);
    assert.equal(exposed.properties.app, "ollama");
    assert.match(
      exposed.locations[0].physicalLocation.artifactLocation.uri,
      /tcp:\/\/127\.0\.0\.1:11434\//,
    );
    const warned = results.find((r) => r.ruleId === "LAN-002");
    assert.ok(warned);
    assert.equal(warned.properties.port, 8188);
  });

  it("emits an empty results array for a clean audit", () => {
    const doc = JSON.parse(
      renderSarif(
        [
          entry({
            classification: "loopback-only",
            address: "127.0.0.1",
            probe: "unauthenticated",
          }),
        ],
        VERSION,
      ),
    );
    assert.deepEqual(doc.runs[0].results, []);
    assert.equal(doc.runs[0].tool.driver.rules.length, 2);
  });
});

describe("CLI", () => {
  it("--help prints Usage and exits 0", () => {
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "--help"],
      { encoding: "utf8" },
    );
    assert.match(out, /Usage/);
  });

  it("--version prints VERSION and exits 0", () => {
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "--version"],
      { encoding: "utf8" },
    );
    assert.equal(out.trim(), VERSION);
  });

  itIfCollector("card prints a counts-only SVG", () => {
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "card"],
      { encoding: "utf8", timeout: 30000 },
    );
    assert.match(out, /<svg/);
    assert.match(out, /LISTENERS/);
  });

  itIfCollector("--sarif prints parseable SARIF 2.1.0", () => {
    const out = execFileSync(
      process.execPath,
      [join(repo, "src", "lanleak.js"), "--sarif"],
      { encoding: "utf8", timeout: 30000 },
    );
    const doc = JSON.parse(out);
    assert.equal(doc.version, "2.1.0");
    assert.ok(Array.isArray(doc.runs[0].results));
  });
});
