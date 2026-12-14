// Soroban Sentinel — static security scanner for Soroban (Rust) contracts.
// Deterministic, dependency-free detectors tuned to Soroban-specific bug
// classes that generic Rust linters miss: missing require_auth on state
// mutators, unchecked token transfers, TTL/storage footguns, admin
// centralization, panics reachable by untrusted input, and more.
import { createHash } from "node:crypto";

const SEVERITY_WEIGHT = { critical: 40, high: 25, medium: 12, low: 5, info: 1 };

// Each detector: id, severity, title, advice, test(lines, ctx) -> hits[]
// A hit is { line, snippet, detail }.
export const DETECTORS = [
  {
    id: "SS001",
    severity: "critical",
    title: "State-mutating entry point without require_auth",
    advice:
      "Call `address.require_auth()` (or require_auth_for_args) for the actor before mutating state or moving funds.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (!fn.isPublic) continue;
        const mutates = /\.(set|remove|extend_ttl)\s*\(|transfer\s*\(|mint\s*\(|burn\s*\(/.test(fn.body);
        const authed = /require_auth/.test(fn.body);
        if (mutates && !authed && !/^(initialize|init|__constructor)$/.test(fn.name)) {
          hits.push({
            line: fn.line,
            snippet: fn.signature,
            detail: `pub fn ${fn.name} mutates state/moves funds but never calls require_auth`,
          });
        }
      }
      return hits;
    },
  },
  {
    id: "SS002",
    severity: "high",
    title: "Token transfer/mint/burn without authorization in scope",
    advice: "Authorize the sender/admin before any token movement.",
    test(lines, ctx) {
      const hits = [];
      lines.forEach((line, i) => {
        if (/\.(transfer|mint|burn|transfer_from)\s*\(/.test(line)) {
          const fn = ctx.functionAt(i);
          if (fn && !/require_auth/.test(fn.body)) {
            hits.push({ line: i + 1, snippet: line.trim(), detail: `token movement inside ${fn.name} with no require_auth in that function` });
          }
        }
      });
      return hits;
    },
  },
  {
    id: "SS003",
    severity: "high",
    title: "initialize/init without one-time guard (re-initialization)",
    advice: "Guard initialization with an `has()` check so an attacker cannot re-initialize and seize admin.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (/^(initialize|init|__constructor)$/.test(fn.name) && fn.isPublic) {
          if (!/\.has\s*\(|already|panic!|assert!/.test(fn.body)) {
            hits.push({ line: fn.line, snippet: fn.signature, detail: `${fn.name} sets state with no already-initialized guard` });
          }
        }
      }
      return hits;
    },
  },
  {
    id: "SS004",
    severity: "medium",
    title: "unwrap/expect/panic reachable from entry point",
    advice: "Return a typed contract error instead of panicking; panics brick calls and leak DoS surface.",
    test(lines, ctx) {
      const hits = [];
      lines.forEach((line, i) => {
        if (/\.unwrap\s*\(\)|panic!\s*\(|unreachable!\s*\(/.test(line) && !line.trim().startsWith("//")) {
          const fn = ctx.functionAt(i);
          if (fn && fn.isPublic) {
            hits.push({ line: i + 1, snippet: line.trim(), detail: `panic path inside pub fn ${fn.name}` });
          }
        }
      });
      return hits;
    },
  },
  {
    id: "SS005",
    severity: "medium",
    title: "Persistent/instance storage written without TTL extension",
    advice: "Call extend_ttl on instance/persistent entries; archived entries silently break the contract.",
    test(lines, ctx) {
      const writes = lines.some((l) => /storage\(\)\.(persistent|instance)\(\)\.set\s*\(/.test(l));
      const extendsTtl = lines.some((l) => /extend_ttl\s*\(/.test(l));
      if (writes && !extendsTtl) {
        const i = lines.findIndex((l) => /storage\(\)\.(persistent|instance)\(\)\.set\s*\(/.test(l));
        return [{ line: i + 1, snippet: lines[i].trim(), detail: "storage writes exist but extend_ttl is never called in this file" }];
      }
      return [];
    },
  },
  {
    id: "SS006",
    severity: "medium",
    title: "Unchecked arithmetic on amounts/balances",
    advice: "Use checked_add/checked_sub (or i128 with explicit bounds) for amounts; overflow traps or wraps value.",
    test(lines) {
      const hits = [];
      lines.forEach((line, i) => {
        if (/(amount|balance|total|supply|fee|price|shares?)\s*(\+|-|\*)\s*[\w(]/.test(line) && !/checked_|saturating_/.test(line) && !line.trim().startsWith("//")) {
          hits.push({ line: i + 1, snippet: line.trim(), detail: "raw arithmetic on a value-like variable" });
        }
      });
      return hits;
    },
  },
  {
    id: "SS007",
    severity: "high",
    title: "Admin/owner stored but upgrade or admin-change path unguarded",
    advice: "Guard upgrade/set_admin with the stored admin's require_auth; unguarded upgrade = total takeover.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (/^(upgrade|set_admin|change_admin|transfer_ownership|set_owner)$/.test(fn.name) && fn.isPublic) {
          if (!/require_auth/.test(fn.body)) {
            hits.push({ line: fn.line, snippet: fn.signature, detail: `${fn.name} has no require_auth` });
          }
        }
      }
      return hits;
    },
  },
  {
    id: "SS008",
    severity: "medium",
    title: "Cross-contract call result trusted without verification",
    advice: "Verify returned values (balances, prices) against bounds; a hostile callee can lie.",
    test(lines) {
      const hits = [];
      lines.forEach((line, i) => {
        if (/\.(balance|price|rate|get_price|exchange_rate)\s*\(/.test(line) && /Client::new|invoke_contract/.test(lines.slice(Math.max(0,i-2), i + 1).join(" "))) {
          hits.push({ line: i + 1, snippet: line.trim(), detail: "cross-contract value used near balance/price logic — verify bounds manually" });
        }
      });
      return hits;
    },
  },
  {
    id: "SS009",
    severity: "low",
    title: "Ledger timestamp used for value/authorization decisions",
    advice: "Timestamps are validator-influenced within bounds; do not gate funds purely on ledger timestamp.",
    test(lines) {
      const hits = [];
      lines.forEach((line, i) => {
        if (/ledger\(\)\.timestamp\(\)/.test(line) && /(if|require|assert|panic|deadline|expiry|unlock)/.test(lines.slice(Math.max(0, i - 2), i + 3).join(" "))) {
          hits.push({ line: i + 1, snippet: line.trim(), detail: "timestamp gates a decision" });
        }
      });
      return hits;
    },
  },
  {
    id: "SS010",
    severity: "low",
    title: "No events emitted for state-changing entry points",
    advice: "Emit events for deposits/withdrawals/admin changes so indexers and auditors can trace activity.",
    test(lines, ctx) {
      const mutating = ctx.functions.filter((f) => f.isPublic && /\.(set|remove)\s*\(|transfer\s*\(/.test(f.body));
      const emits = lines.some((l) => /events\(\)\.publish|env\.events/.test(l));
      if (mutating.length > 0 && !emits) {
        return [{ line: mutating[0].line, snippet: mutating[0].signature, detail: `${mutating.length} mutating entry point(s), no events published in file` }];
      }
      return [];
    },
  },
];

// Minimal Rust function extractor: finds `pub fn name(...) { ... }` spans
// by brace counting. Good enough for entry-point level analysis.
export function extractFunctions(source) {
  const lines = source.split("\n");
  const functions = [];
  const re = /^\s*(pub\s+)?fn\s+([a-zA-Z_][\w]*)\s*\(/;
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(re);
    if (!m) continue;
    let depth = 0;
    let started = false;
    let end = i;
    for (let j = i; j < lines.length; j++) {
      for (const ch of lines[j]) {
        if (ch === "{") { depth++; started = true; }
        if (ch === "}") depth--;
      }
      if (started && depth <= 0) { end = j; break; }
      end = j;
    }
    functions.push({
      name: m[2],
      isPublic: Boolean(m[1]),
      line: i + 1,
      endLine: end + 1,
      signature: lines[i].trim(),
      body: lines.slice(i, end + 1).join("\n"),
    });
  }
  return functions;
}

export function scanSource(source, file = "<input>") {
  const lines = source.split("\n");
  const functions = extractFunctions(source);
  const ctx = {
    functions,
    functionAt(lineIdx) {
      return functions.find((f) => lineIdx + 1 >= f.line && lineIdx + 1 <= f.endLine) || null;
    },
  };
  const findings = [];
  for (const det of DETECTORS) {
    for (const hit of det.test(lines, ctx)) {
      findings.push({
        id: det.id,
        severity: det.severity,
        title: det.title,
        advice: det.advice,
        file,
        ...hit,
      });
    }
  }
  findings.sort((a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity] || a.line - b.line);
  const penalty = findings.reduce((s, f) => s + SEVERITY_WEIGHT[f.severity], 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  return { file, findings, score, grade, linesScanned: lines.length, entryPoints: functions.filter((f) => f.isPublic).length };
}

export function reportHash(report) {
  const canonical = JSON.stringify({
    file: report.file,
    score: report.score,
    findings: report.findings.map((f) => [f.id, f.line, f.severity]),
  });
  return createHash("sha256").update(canonical).digest("hex");
}

export function toMarkdown(report) {
  const counts = {};
  for (const f of report.findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const summary = Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(", ") || "none";
  let md = `# Soroban Sentinel report — ${report.file}\n\n`;
  md += `- **Security score:** ${report.score}/100 (grade ${report.grade})\n`;
  md += `- **Findings:** ${report.findings.length} (${summary})\n`;
  md += `- **Entry points scanned:** ${report.entryPoints} · **Lines:** ${report.linesScanned}\n`;
  md += `- **Report hash (SHA-256):** \`${reportHash(report)}\`\n\n`;
  if (!report.findings.length) md += "No findings. Ship it — after a human review.\n";
  for (const f of report.findings) {
    md += `## [${f.severity.toUpperCase()}] ${f.id} — ${f.title}\n\n`;
    md += `- Location: \`${f.file}:${f.line}\`\n- Detail: ${f.detail}\n- Code: \`${f.snippet}\`\n- Fix: ${f.advice}\n\n`;
  }
  return md;
}
