// Soroban Sentinel — static security scanner for Soroban (Rust) contracts.
// Deterministic, dependency-free detectors tuned to Soroban-specific bug
// classes that generic Rust linters miss: missing require_auth on state
// mutators, unchecked token transfers, TTL/storage footguns, admin
// centralization, panics reachable by untrusted input, and more.
import { sha256Hex } from "./sha256.mjs";

const SEVERITY_WEIGHT = { critical: 40, high: 25, medium: 12, low: 5, info: 1 };

// Parse `name: Type` parameters from a function's signature head (the body
// up to the first `{`). Commas inside generics (Map<Address, i128>) do not
// split parameters. `env`/`self` are dropped.
function parseParams(fn) {
  const brace = fn.body.indexOf("{");
  const head = brace === -1 ? fn.body : fn.body.slice(0, brace);
  const open = head.indexOf("(");
  if (open === -1) return [];
  let depth = 0;
  let close = -1;
  for (let i = open; i < head.length; i++) {
    if (head[i] === "(") depth++;
    if (head[i] === ")" && --depth === 0) { close = i; break; }
  }
  if (close === -1) return [];
  const parts = [];
  let cur = "";
  depth = 0;
  for (const ch of head.slice(open + 1, close)) {
    if (ch === "<" || ch === "(" || ch === "[") depth++;
    if (ch === ">" || ch === ")" || ch === "]") depth--;
    if (ch === "," && depth === 0) { parts.push(cur); cur = ""; } else cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts
    .map((p) => {
      const m = p.trim().match(/^(?:mut\s+)?([a-zA-Z_]\w*)\s*:\s*(.+)$/s);
      return m ? { name: m[1], type: m[2].trim() } : null;
    })
    .filter((p) => p && p.name !== "env" && p.name !== "self");
}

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
          // Private helper called only from authorized entry points is
          // covered by the caller's require_auth (e.g. atomic_swap's
          // move_token) — flagging it would be a false positive.
          const coveredByCaller =
            fn && !fn.isPublic &&
            ctx.functions.some(
              (caller) => caller !== fn && /require_auth/.test(caller.body) &&
                new RegExp(`\\b${fn.name}\\s*\\(`).test(caller.body),
            );
          if (fn && !/require_auth/.test(fn.body) && !coveredByCaller) {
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
  {
    id: "SS011",
    severity: "medium",
    title: "i128 amount parameter used without positivity check",
    advice:
      "Reject `amount <= 0` at entry (assert!/typed error). A negative i128 inverts deposit/withdraw accounting; do not rely on the token contract to reject it for you.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (!fn.isPublic) continue;
        if (!/transfer\s*\(|mint\s*\(|burn\s*\(|\.set\s*\(/.test(fn.body)) continue;
        for (const p of parseParams(fn)) {
          if (!/\bi128\b/.test(p.type)) continue;
          if (!/(amount|amt|value|quantity|qty|shares)/i.test(p.name)) continue;
          const guard = new RegExp(
            `\\b${p.name}\\s*(<=|<)\\s*[01]\\b|\\b${p.name}\\s*>\\s*0\\b|\\b0\\s*<\\s*${p.name}\\b`
          );
          if (!guard.test(fn.body)) {
            hits.push({
              line: fn.line,
              snippet: fn.signature,
              detail: `pub fn ${fn.name} moves funds/state with i128 ${p.name} but never checks ${p.name} > 0`,
            });
          }
        }
      }
      return hits;
    },
  },
  {
    id: "SS012",
    severity: "high",
    title: "try_invoke_contract result discarded (cross-contract failure ignored)",
    advice:
      "Handle the Result from try_invoke_contract (match/?/is_err check). Discarding it lets accounting continue after the callee failed — unlike invoke_contract, try_ does not trap for you.",
    test(lines) {
      const hits = [];
      lines.forEach((line, i) => {
        if (!/try_invoke_contract/.test(line) || line.trim().startsWith("//")) return;
        const t = line.trim();
        const discarded =
          /^let\s+_\s*=/.test(t) ||
          (i > 0 && /let\s+_\s*=\s*$/.test(lines[i - 1].trim())) ||
          (/^(env|self)\b/.test(t) && !t.includes("?")) ||
          /\.ok\s*\(\s*\)\s*;\s*$/.test(t);
        if (discarded) {
          hits.push({ line: i + 1, snippet: t, detail: "try_invoke_contract Result is discarded; callee failure will be silently ignored" });
        }
      });
      return hits;
    },
  },
  {
    id: "SS013",
    severity: "medium",
    title: "Unbounded loop over caller-supplied Vec/Map or count (budget DoS)",
    advice:
      "Cap caller-controlled iteration (`assert!(items.len() <= MAX)`) — Soroban CPU/memory budgets make unbounded loops a denial-of-service / griefing vector as the collection grows.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (!fn.isPublic) continue;
        for (const p of parseParams(fn)) {
          const isCollection = /\b(Vec|Map)\s*</.test(p.type);
          const isCount = /\b(u32|u64|usize)\b/.test(p.type);
          if (!isCollection && !isCount) continue;
          const loops = isCollection
            ? new RegExp(`for\\s+[^\\n{]*\\bin\\s+&?${p.name}\\b|\\b${p.name}\\.(iter|keys|values)\\s*\\(\\s*\\)\\s*\\.for_each`)
            : new RegExp(`for\\s+\\w+\\s+in\\s+0\\.\\.=??${p.name}\\b`);
          if (!loops.test(fn.body)) continue;
          const bounded = isCollection
            ? new RegExp(`\\b${p.name}\\.len\\s*\\(\\s*\\)\\s*(<=?|>=?|==)`)
            : new RegExp(`(assert!|if)[^\\n]*\\b${p.name}\\s*(<=?|>=?)`);
          if (!bounded.test(fn.body)) {
            hits.push({
              line: fn.line,
              snippet: fn.signature,
              detail: `pub fn ${fn.name} loops over caller-supplied ${p.name} (${p.type}) with no length/count bound`,
            });
          }
        }
      }
      return hits;
    },
  },
  {
    id: "SS014",
    severity: "critical",
    title: "require_auth on a caller-supplied address in admin/upgrade path (wrong-address auth)",
    advice:
      "Authorize the admin read from storage, not an address parameter: an attacker passes their own address, authorizes themselves, and takes over. Load the stored admin/owner and call require_auth on that.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (!fn.isPublic) continue;
        if (!/^(upgrade|set_admin|change_admin|transfer_ownership|set_owner|pause|unpause)$/.test(fn.name)) continue;
        const receivers = [...fn.body.matchAll(/\b([a-zA-Z_]\w*)\.require_auth(?:_for_args)?\s*\(/g)].map((m) => m[1]);
        if (!receivers.length) continue; // no auth at all is SS007's job
        const paramNames = new Set(parseParams(fn).map((p) => p.name));
        const readsStoredAdmin =
          /\.get\s*\([^)]*(admin|owner)/i.test(fn.body) ||
          /\b(admin|owner)\w*\s*(?::[^=]+)?=[^;]*\.get\s*\(/i.test(fn.body);
        if (!readsStoredAdmin && receivers.every((r) => paramNames.has(r))) {
          hits.push({
            line: fn.line,
            snippet: fn.signature,
            detail: `${fn.name} only calls require_auth on parameter(s) ${[...new Set(receivers)].join(", ")} and never reads the stored admin/owner — anyone can authorize themselves`,
          });
        }
      }
      return hits;
    },
  },
  {
    id: "SS015",
    severity: "high",
    title: "require_auth called after state mutation / token movement (auth too late)",
    advice:
      "Authorize first, then mutate: move require_auth to the top of the entry point, before any storage write or token transfer/mint/burn, so an unauthorized call fails before effects happen.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (!fn.isPublic || /^(initialize|init|__constructor)$/.test(fn.name)) continue;
        const bodyLines = fn.body.split("\n");
        const authAt = bodyLines.findIndex((l) => /require_auth/.test(l));
        if (authAt === -1) continue; // no auth at all is SS001/SS007's job
        const mutateAt = bodyLines.findIndex(
          (l) => /\.(set|remove)\s*\(/.test(l) || /\.(transfer|transfer_from|mint|burn)\s*\(/.test(l),
        );
        if (mutateAt !== -1 && mutateAt < authAt) {
          hits.push({
            line: fn.line + mutateAt,
            snippet: bodyLines[mutateAt].trim(),
            detail: `pub fn ${fn.name} mutates state/moves tokens on this line but only calls require_auth ${authAt - mutateAt} line(s) later`,
          });
        }
      }
      return hits;
    },
  },
  {
    id: "SS016",
    severity: "medium",
    title: "Balance/admin/owner value kept in temporary storage (expires)",
    advice:
      "Temporary entries expire and are deleted, not archived-and-restorable. Keep balances, admin and ownership in persistent/instance storage with extend_ttl; reserve temporary storage for short-lived data like allowances.",
    test(lines) {
      const hits = [];
      lines.forEach((line, i) => {
        if (/storage\(\)\.temporary\(\)\.set\s*\(/.test(line) &&
            /(balance|admin|owner|total_supply|supply)/i.test(line) &&
            !line.trim().startsWith("//")) {
          hits.push({
            line: i + 1,
            snippet: line.trim(),
            detail: "long-lived value (balance/admin/owner/supply) written to temporary storage, which expires and is deleted",
          });
        }
      });
      return hits;
    },
  },
  {
    id: "SS017",
    severity: "high",
    title: "Caller-supplied token address trusted for transfer + balance credit (fake-token attack)",
    advice:
      "Do not trust a token/asset address parameter: load the configured token from storage (or assert the parameter equals it) before transferring and crediting balances. Otherwise an attacker passes a fake token contract whose transfer is a no-op and still gets credited.",
    test(lines, ctx) {
      const hits = [];
      for (const fn of ctx.functions) {
        if (!fn.isPublic || /^(initialize|init|__constructor)$/.test(fn.name)) continue;
        // Must move tokens and credit/write state — that pairing is what
        // makes a fake token profitable.
        if (!/\.(transfer|transfer_from)\s*\(/.test(fn.body)) continue;
        if (!/\.set\s*\(/.test(fn.body)) continue;
        for (const p of parseParams(fn)) {
          if (!/^(token|asset)/i.test(p.name) || !/\bAddress\b/.test(p.type)) continue;
          const clientFromParam = new RegExp(
            `Client::new\\s*\\([^)]*&\\s*${p.name}\\b`
          );
          if (!clientFromParam.test(fn.body)) continue;
          // Safe pattern: token read back from storage, or the parameter
          // is compared against the stored/configured token.
          const readsStoredToken =
            /\.get\s*\([^)]*(token|asset)/i.test(fn.body) ||
            new RegExp(`\\b\\w*(token|asset)\\w*\\s*(?::[^=]+)?=[^;]*\\.get\\s*\\(`, "i").test(fn.body);
          const compared = new RegExp(
            `\\b${p.name}\\s*(==|!=)|(?:==|!=)\\s*&?${p.name}\\b`
          ).test(fn.body);
          if (!readsStoredToken && !compared) {
            hits.push({
              line: fn.line,
              snippet: fn.signature,
              detail: `pub fn ${fn.name} builds a token client from caller-supplied ${p.name}, transfers, and writes state without checking ${p.name} against a stored token — a fake token contract can no-op the transfer while the balance is still credited`,
            });
          }
        }
      }
      return hits;
    },
  },
  {
    id: "SS018",
    severity: "medium",
    title: "Value cast to smaller integer type truncates amount/balance (as u32/u64/usize)",
    advice:
      "Use try_into()/try_from() with an error path (or keep i128/u128) instead of `as` casts on amounts: `as` silently truncates large values, so accounting diverges from the real balance.",
    test(lines) {
      const hits = [];
      lines.forEach((line, i) => {
        if (line.trim().startsWith("//")) return;
        const m = line.match(
          /\b\w*(?:amount|balance|total|supply|fee|price|shares)\w*\s+as\s+(u32|u64|usize)\b/i
        );
        if (m) {
          hits.push({
            line: i + 1,
            snippet: line.trim(),
            detail: `value-like variable cast with \`as ${m[1]}\` — truncation is silent for large i128 amounts; use a checked conversion`,
          });
        }
      });
      return hits;
    },
  },
  {
    id: "SS019",
    severity: "medium",
    title: "Ledger sequence/timestamp used as randomness (predictable winner/draw)",
    advice:
      "Ledger sequence and timestamp are public and validator-influenced — never derive winners, draws, or random outcomes from them. Use a commit-reveal scheme or an external randomness/VRF source. (Distinct from SS009: there the timestamp gates a deadline; here it decides an outcome.)",
    test(lines, ctx) {
      const hits = [];
      lines.forEach((line, i) => {
        if (line.trim().startsWith("//")) return;
        if (!/ledger\(\)\.(sequence|timestamp)\s*\(\)/.test(line)) return;
        const window = lines.slice(Math.max(0, i - 2), i + 3).join("\n");
        const keywordNear = /\b(random|rand|winner|lottery|draw|raffle|jackpot)\b/i.test(window);
        const moduloSameLine = /%/.test(line);
        // `let seed = env.ledger().sequence(); ... seed % n` — the modulo
        // lands on the derived variable later in the same function.
        let derivedModulo = false;
        const assign = line.match(/\blet\s+(?:mut\s+)?([a-zA-Z_]\w*)\s*(?::[^=]+)?=/);
        if (assign) {
          const fn = ctx.functionAt(i);
          const scope = fn ? fn.body : window;
          derivedModulo = new RegExp(`\\b${assign[1]}\\s*%`).test(scope);
        }
        if (keywordNear || moduloSameLine || derivedModulo) {
          hits.push({
            line: i + 1,
            snippet: line.trim(),
            detail: "ledger sequence/timestamp feeds a modulo/random/winner decision — predictable and validator-influenced",
          });
        }
      });
      return hits;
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
  return sha256Hex(canonical);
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
