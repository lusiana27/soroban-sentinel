import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { scanSource, reportHash, extractFunctions } from "../src/scanner.mjs";

const vuln = readFileSync(new URL("../examples/vulnerable-vault/src/lib.rs", import.meta.url), "utf8");
const safe = readFileSync(new URL("../examples/safe-vault/src/lib.rs", import.meta.url), "utf8");

test("extracts public entry points", () => {
  const fns = extractFunctions(vuln).filter((f) => f.isPublic);
  assert.deepEqual(fns.map((f) => f.name), ["initialize", "deposit", "withdraw", "set_admin"]);
});

test("vulnerable vault: critical/high findings, low score", () => {
  const r = scanSource(vuln, "vuln.rs");
  const ids = new Set(r.findings.map((f) => f.id));
  assert.ok(ids.has("SS001"), "missing require_auth");
  assert.ok(ids.has("SS002"), "unauthenticated transfer");
  assert.ok(ids.has("SS003"), "re-initialization");
  assert.ok(ids.has("SS007"), "unguarded set_admin");
  assert.ok(r.score < 35, `score ${r.score} should be failing`);
});

test("safe vault scores far higher than vulnerable", () => {
  const a = scanSource(vuln, "vuln.rs");
  const b = scanSource(safe, "safe.rs");
  assert.ok(b.score > a.score + 40, `safe ${b.score} vs vuln ${a.score}`);
  assert.ok(!b.findings.some((f) => f.severity === "critical"));
});

test("report hash is deterministic and content-bound", () => {
  const r1 = scanSource(vuln, "vuln.rs");
  const r2 = scanSource(vuln, "vuln.rs");
  assert.equal(reportHash(r1), reportHash(r2));
  assert.notEqual(reportHash(r1), reportHash(scanSource(safe, "safe.rs")));
  assert.match(reportHash(r1), /^[0-9a-f]{64}$/);
});
