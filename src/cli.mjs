#!/usr/bin/env node
// Soroban Sentinel CLI
//   node src/cli.mjs scan <contract.rs> [--md] [--json] [--attest]
//                                        [--fail-on critical|high|medium|low]
// --fail-on makes the scan a CI gate: exit 1 when a finding at or above
// the given severity exists (default: report only, exit 0).
import { readFileSync } from "node:fs";
import { scanSource, toMarkdown, reportHash } from "./scanner.mjs";

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const [cmd, file, ...flags] = process.argv.slice(2);
const failIdx = flags.indexOf("--fail-on");
const failOn = failIdx === -1 ? null : flags[failIdx + 1];
if (cmd !== "scan" || !file || (failOn !== null && !(failOn in RANK))) {
  console.error("Usage: node src/cli.mjs scan <contract.rs> [--md] [--json] [--attest] [--fail-on critical|high|medium|low]");
  process.exit(2);
}
const source = readFileSync(file, "utf8");
const report = scanSource(source, file);

if (flags.includes("--json")) {
  console.log(JSON.stringify({ ...report, hash: reportHash(report) }, null, 2));
} else if (flags.includes("--md")) {
  console.log(toMarkdown(report));
} else {
  console.log(`Soroban Sentinel — ${file}`);
  console.log(`Score ${report.score}/100 (grade ${report.grade}) · ${report.findings.length} finding(s) · ${report.entryPoints} entry points`);
  for (const f of report.findings) {
    console.log(`  [${f.severity.toUpperCase()}] ${f.id} line ${f.line}: ${f.title} — ${f.detail}`);
  }
  console.log(`Report hash: ${reportHash(report)}`);
}

if (flags.includes("--attest")) {
  const { attestReportHash } = await import("./attest.mjs");
  const out = await attestReportHash(reportHash(report), report);
  console.log(`Attested on Stellar testnet: ${out.txHash}`);
  console.log(`Explorer: ${out.explorer}`);
  console.log(`Attester account: ${out.account}`);
}

if (failOn && report.findings.some((f) => RANK[f.severity] >= RANK[failOn])) {
  console.error(`FAIL: finding(s) at or above '${failOn}' severity`);
  process.exit(1);
}
