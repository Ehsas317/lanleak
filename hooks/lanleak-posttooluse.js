#!/usr/bin/env node
// lanleak PostToolUse agent hook (Claude Code / OpenCode).
//
// After a shell tool call, re-audit listening ports and compare against the
// baseline snapshot from the previous hook run. If the last tool call opened
// a new LAN-visible listener, emit a decision-block JSON on stdout so the
// agent sees why it must bind loopback or add authentication instead.
//
// The baseline is refreshed on every run. The first run only sets it.
// This script must never break the agent workflow: every failure path
// exits 0 silently.
//
// State location: $LANLEAK_HOOK_STATE, else
// ~/.cache/lanleak/hook-baseline.json

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  audit,
  hookDecision,
  isShellToolName,
  parseHookInput,
} from "../src/lanleak.ts";

const STATE =
  process.env.LANLEAK_HOOK_STATE ||
  join(homedir(), ".cache", "lanleak", "hook-baseline.json");

function readStdin() {
  // Hook payloads arrive on a pipe. On a TTY there is no payload — and
  // reading would block forever, so never read from a terminal.
  if (process.stdin.isTTY) return "";
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

async function main() {
  const parsed = parseHookInput(readStdin());
  // Non-shell tools (Read, Write, web search, ...) cannot have opened a
  // port via a command line — skip without touching the baseline, so the
  // comparison stays "previous shell call vs this shell call".
  if (parsed && !isShellToolName(parsed.toolName)) return;

  let prev = null;
  try {
    if (existsSync(STATE)) prev = JSON.parse(readFileSync(STATE, "utf8"));
  } catch {
    prev = null;
  }
  if (!Array.isArray(prev)) prev = null;

  const { entries: current } = await audit();
  try {
    mkdirSync(dirname(STATE), { recursive: true });
    writeFileSync(STATE, JSON.stringify(current));
  } catch {
    // Baseline is best-effort; a read-only cache dir must not break the agent.
  }

  // No usable baseline (first run ever, or corrupt state): this run only
  // seeds it. Diffing against "nothing" would blame this tool call for
  // every pre-existing LAN-visible listener on the machine.
  if (prev === null) return;

  const decision = hookDecision(prev, current);
  if (decision.blocked) {
    console.log(JSON.stringify({ decision: "block", reason: decision.reason }));
  }
}

main().catch(() => {
  // Hooks must never break the agent: swallow everything, exit silently.
  process.exit(0);
});
