// Chaos/fuzz suite: seeded mutation fuzzing of every pure parser/renderer
// plus a live listener-churn test. Deterministic (fixed PRNG seed) — the
// invariant under chaos is: never throws, always returns sane shapes.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import net from "node:net";
import {
  parseListeners,
  parseWindowsListeners,
  parseDockerPorts,
  parseFirewallState,
  parseIgnorePatterns,
  applyIgnoreList,
  applyDockerEnrichment,
  classify,
  fingerprint,
  renderText,
  renderJson,
  renderSarif,
  renderCard,
  diffSnapshots,
  interpretSelftest,
  handleMcpRequest,
  handleMcpLine,
  audit,
  VERSION,
} from "../src/lanleak.js";

const here = fileURLToPath(import.meta.url);
const repo = join(dirname(here), "..");

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function mutate(rng, s) {
  const ops = [
    (x) => x.slice(0, Math.floor(rng() * (x.length + 1))),
    (x) => {
      const i = Math.floor(rng() * (x.length + 1));
      return (
        x.slice(0, i) +
        String.fromCharCode(Math.floor(rng() * 0x3000)) +
        x.slice(i)
      );
    },
    (x) => x.split("\n").reverse().join("\n"),
    (x) =>
      x
        .split("\n")
        .map((l) => (rng() < 0.3 ? l + " " + l : l))
        .join("\n"),
    () =>
      Array.from({ length: Math.floor(rng() * 24) }, () =>
        String.fromCharCode(Math.floor(rng() * 256)),
      ).join(""),
    (x) => x.replaceAll("\n", "\r\n"),
    (x) => x + "\n" + "garbage ".repeat(Math.floor(rng() * 40)),
    (x) => x.replaceAll(":", ";"),
  ];
  let out = s;
  const n = 1 + Math.floor(rng() * 3);
  for (let i = 0; i < n; i++) out = ops[Math.floor(rng() * ops.length)](out);
  return out;
}

function assertListenersSane(listeners) {
  assert.ok(Array.isArray(listeners));
  for (const l of listeners) {
    assert.equal(typeof l.command, "string");
    assert.equal(typeof l.pid, "string");
    assert.equal(typeof l.address, "string");
    assert.ok(
      Number.isInteger(l.port) && l.port >= 1 && l.port <= 65535,
      `bad port ${l.port} from ${JSON.stringify(l)}`,
    );
  }
}

function fixture(name) {
  return readFileSync(join(repo, "tests", "fixtures", name), "utf8");
}

describe("chaos: parsers never throw on mutated garbage", () => {
  it("parseListeners survives mutated lsof/ss/windows/docker soup", () => {
    const rng = mulberry32(0xc0ffee);
    const bases = [
      fixture("lsof-macos.txt"),
      fixture("ss-linux.txt"),
      fixture("get-nettcpconnection-win.txt"),
      fixture("docker-ps.txt"),
    ];
    for (let i = 0; i < 250; i++) {
      const soup = mutate(rng, bases[Math.floor(rng() * bases.length)]);
      assertListenersSane(parseListeners(soup));
    }
  });

  it("parseWindowsListeners survives mutated garbage", () => {
    const rng = mulberry32(0xbada55);
    const base = fixture("get-nettcpconnection-win.txt");
    for (let i = 0; i < 250; i++) {
      assertListenersSane(parseWindowsListeners(mutate(rng, base)));
    }
  });

  it("parseDockerPorts survives mutated garbage", () => {
    const rng = mulberry32(0xd0c4e2);
    const base = fixture("docker-ps.txt");
    for (let i = 0; i < 250; i++) {
      const mappings = parseDockerPorts(mutate(rng, base));
      assert.ok(Array.isArray(mappings));
      for (const m of mappings) {
        assert.equal(typeof m.container, "string");
        assert.ok(m.container.length > 0);
        assert.ok(
          Number.isInteger(m.hostPort) &&
            m.hostPort >= 0 &&
            m.hostPort <= 65535,
        );
        assert.ok(
          Number.isInteger(m.containerPort) &&
            m.containerPort >= 1 &&
            m.containerPort <= 65535,
        );
      }
    }
  });

  it("parseFirewallState always answers on/off/unknown", () => {
    const rng = mulberry32(0xf12e);
    const fragments = [
      "State = ",
      "0",
      "2",
      "Mode:",
      "Limit incoming",
      "off",
      "on",
      ":",
      "=",
      "firewall",
      "\n",
      "garbage",
    ];
    for (let i = 0; i < 300; i++) {
      const s = Array.from(
        { length: Math.floor(rng() * 8) },
        () => fragments[Math.floor(rng() * fragments.length)],
      ).join(" ");
      assert.ok(["on", "off", "unknown"].includes(parseFirewallState(s)));
    }
  });

  it("parseIgnorePatterns + applyIgnoreList survive garbage", () => {
    const rng = mulberry32(0x1617);
    for (let i = 0; i < 250; i++) {
      const patterns = parseIgnorePatterns(
        mutate(rng, "rapportd\nollama:11434\n:22\n# c\n"),
      );
      assert.ok(Array.isArray(patterns));
      for (const p of patterns) {
        assert.equal(typeof p.name, "string");
        assert.ok(
          p.port === null ||
            (Number.isInteger(p.port) && p.port >= 1 && p.port <= 65535),
        );
      }
      const out = applyIgnoreList(
        [{ app: "ollama", command: "ollama", port: 11434 }],
        patterns,
      );
      assert.ok(Array.isArray(out) && out.length <= 1);
    }
  });
});

describe("chaos: classify/fingerprint boundaries", () => {
  it("classify total over fuzzed addresses and ports", () => {
    const rng = mulberry32(0xc1a55);
    const addrs = [
      "",
      "127.0.0.1",
      "::1",
      "[::1]",
      "*",
      "0.0.0.0",
      "::",
      "localhost",
      "LOCALHOST",
      "::ffff:127.0.0.1",
      "999.1.1.1",
      "a:b:c",
      " 127.0.0.1 ",
      "127.999.0.1",
      "fe80::1%en0",
    ];
    const ports = [
      0,
      1,
      80,
      11434,
      65535,
      65536,
      -1,
      NaN,
      Infinity,
      3.5,
      "80",
      null,
      undefined,
    ];
    for (let i = 0; i < 300; i++) {
      const r = classify(
        addrs[Math.floor(rng() * addrs.length)],
        ports[Math.floor(rng() * ports.length)],
      );
      assert.ok(
        ["loopback-only", "lan-visible", "unknown"].includes(r),
        `classify -> ${r}`,
      );
    }
    assert.equal(classify("127.0.0.1", 80), "loopback-only");
    assert.equal(classify("0.0.0.0", 80), "lan-visible");
  });

  it("fingerprint total over fuzzed commands and ports", () => {
    const rng = mulberry32(0xf16e2);
    const cmds = [
      "",
      "ollama",
      "OLLAMA",
      "llama-server",
      "vite",
      "next",
      "comfyui",
      "python3",
      "weird\x00name",
      "x".repeat(500),
    ];
    const ports = [0, 1, 11434, 8188, 2375, 99999, -5, NaN];
    for (let i = 0; i < 300; i++) {
      const fp = fingerprint(
        cmds[Math.floor(rng() * cmds.length)],
        ports[Math.floor(rng() * ports.length)],
      );
      assert.equal(typeof fp.app, "string");
      assert.ok(fp.app.length > 0);
    }
    assert.equal(fingerprint("ollama", 9999).app, "ollama");
    assert.equal(fingerprint("llama-server", 9999).app, "llama.cpp");
  });
});

function randomEntry(rng) {
  const pick = (arr) => arr[Math.floor(rng() * arr.length)];
  return {
    app: pick(["ollama", "x", "", "weird app", "docker", "ComfyUI"]),
    address: pick(["*", "127.0.0.1", "0.0.0.0", "::1", "192.168.1.5", ""]),
    port: pick([0, 1, 80, 11434, 65535, 65536, -1]),
    pid: pick(["", "0", "123", "abc"]),
    command: pick(["ollama", "", "vite", "weird cmd"]),
    classification: pick(["loopback-only", "lan-visible", "unknown"]),
    probe: pick(["unauthenticated", "auth-required", "responds", "unknown", "skipped"]),
  };
}

describe("chaos: renderers survive fuzzed entries", () => {
  it("text/json/sarif/card always produce parseable output", () => {
    const rng = mulberry32(0xee551);
    for (let i = 0; i < 100; i++) {
      const entries = Array.from({ length: Math.floor(rng() * 6) }, () =>
        randomEntry(rng),
      );
      const text = renderText(entries);
      assert.match(text, /# lanleak/);
      const json = JSON.parse(renderJson(entries, VERSION));
      assert.equal(json.counts.total, entries.length);
      const sarif = JSON.parse(renderSarif(entries, VERSION));
      assert.equal(sarif.version, "2.1.0");
      assert.equal(
        sarif.runs[0].results.length,
        entries.filter((e) => e.classification === "lan-visible").length,
      );
      const card = renderCard(entries, VERSION);
      assert.match(card, /<svg/);
      assert.match(card, /LISTENERS/);
    }
  });

  it("diffSnapshots invariants hold on fuzzed lists", () => {
    const rng = mulberry32(0xd1ff);
    for (let i = 0; i < 150; i++) {
      const mk = () =>
        Array.from({ length: Math.floor(rng() * 6) }, () => randomEntry(rng));
      const diff = diffSnapshots(mk(), mk());
      const keyOf = (e) => `${e.app}:${e.port}`;
      const addedKeys = new Set(diff.added.map(keyOf));
      for (const e of diff.removed) assert.ok(!addedKeys.has(keyOf(e)));
      for (const bucket of [diff.added, diff.removed]) {
        for (const e of bucket) assert.equal(e.classification, "lan-visible");
      }
      for (const c of diff.changed) {
        assert.equal(c.after.classification, "lan-visible");
        assert.equal(c.key, keyOf(c.after));
      }
    }
  });

  it("applyDockerEnrichment never breaks entries", () => {
    const rng = mulberry32(0xcafe);
    for (let i = 0; i < 100; i++) {
      const entries = Array.from({ length: Math.floor(rng() * 5) }, () =>
        randomEntry(rng),
      );
      const mappings = Array.from({ length: Math.floor(rng() * 4) }, () => ({
        container: "c" + Math.floor(rng() * 3),
        hostPort: Math.floor(rng() * 70000) - 1000,
        containerPort: 80,
      }));
      const out = applyDockerEnrichment(entries, mappings);
      assert.equal(out.length, entries.length);
      for (let j = 0; j < out.length; j++) {
        assert.equal(out[j].app, entries[j].app);
        assert.equal(out[j].port, entries[j].port);
      }
    }
  });
});

describe("chaos: kernel verdict logic is total", () => {
  it("interpretSelftest over all 16 probe combinations", () => {
    const statuses = new Set(["hijackable", "not-exploitable", "inconclusive"]);
    for (const childBindOk of [false, true]) {
      for (const childBindRefused of [false, true]) {
        for (const childGotConnection of [false, true]) {
          for (const parentGotConnection of [false, true]) {
            const v = interpretSelftest({
              childBindOk,
              childBindRefused,
              childGotConnection,
              parentGotConnection,
            });
            assert.ok(statuses.has(v.status), JSON.stringify(v));
            assert.equal(typeof v.detail, "string");
            assert.ok(v.detail.length > 0);
            if (childGotConnection) assert.equal(v.status, "hijackable");
          }
        }
      }
    }
  });
});

describe("chaos: MCP handler total over fuzzed messages", () => {
  const fakeAudit = async () => ({ entries: [], firewall: "unknown" });
  const fakeSelftest = async () => ({ applicable: false, reason: "fuzz" });

  it("handleMcpRequest never throws on random request shapes", async () => {
    const rng = mulberry32(0x3089);
    const pick = (arr) => arr[Math.floor(rng() * arr.length)];
    const methods = [
      "initialize",
      "ping",
      "tools/list",
      "tools/call",
      "bogus",
      "",
      undefined,
      42,
      null,
    ];
    const paramsPool = [
      {},
      { name: "lanleak_audit" },
      { name: "lanleak_selftest" },
      { name: "nope" },
      { protocolVersion: "2024-11-05" },
      null,
      "str",
      7,
    ];
    for (let i = 0; i < 200; i++) {
      const req = {};
      if (rng() < 0.85) req.jsonrpc = "2.0";
      if (rng() < 0.8) req.id = pick([1, "x", null, 0]);
      if (rng() < 0.9) req.method = pick(methods);
      if (rng() < 0.5) req.params = pick(paramsPool);
      const res = await handleMcpRequest(req, fakeAudit, fakeSelftest);
      if (res !== null) {
        assert.equal(res.jsonrpc, "2.0");
        assert.ok("result" in res || "error" in res, JSON.stringify(res));
      }
    }
  });

  it("handleMcpLine survives mutated JSON lines", async () => {
    const rng = mulberry32(0x11fe);
    const base = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: {},
    });
    for (let i = 0; i < 150; i++) {
      const line = mutate(rng, base);
      const out = await handleMcpLine(line, fakeAudit, fakeSelftest);
      if (out !== null) {
        const parsed = JSON.parse(out);
        assert.equal(parsed.jsonrpc, "2.0");
      }
    }
  });
});

describe("chaos: live listener churn mid-audit", () => {
  it("audit survives listeners appearing and vanishing", async () => {
    const servers = [];
    async function listen(host) {
      const srv = net.createServer();
      await new Promise((resolve, reject) => {
        srv.once("error", reject);
        srv.listen(0, host, resolve);
      });
      servers.push(srv);
      return srv.address().port;
    }
    try {
      const wild1 = await listen("0.0.0.0");
      const loop1 = await listen("127.0.0.1");
      const wild2 = await listen("0.0.0.0");
      const loop2 = await listen("127.0.0.1");

      const first = await audit();
      const byPort = (res, p) => res.entries.find((e) => e.port === p);
      assert.ok(byPort(first, wild1), "wildcard listener 1 missing");
      assert.ok(byPort(first, loop1), "loopback listener 1 missing");
      assert.ok(byPort(first, wild2), "wildcard listener 2 missing");
      assert.ok(byPort(first, loop2), "loopback listener 2 missing");
      assert.equal(byPort(first, wild1).classification, "lan-visible");
      assert.equal(byPort(first, loop1).classification, "loopback-only");

      await new Promise((r) => servers[0].close(r));
      await new Promise((r) => servers[2].close(r));

      const second = await audit();
      assert.ok(
        !byPort(second, wild1),
        "killed wildcard listener still reported",
      );
      assert.ok(
        !byPort(second, wild2),
        "killed wildcard listener 2 still reported",
      );
      assert.ok(byPort(second, loop1), "surviving loopback listener vanished");
    } finally {
      for (const s of servers) {
        try {
          s.close();
        } catch {
          // already closed
        }
      }
    }
  });
});
