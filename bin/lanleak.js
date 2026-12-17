#!/usr/bin/env node
import { main } from "../src/lanleak.js";

main().catch((err) => {
  console.error("lanleak:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
