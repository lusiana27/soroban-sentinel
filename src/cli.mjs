#!/usr/bin/env node
// Soroban Sentinel CLI
//   node src/cli.mjs scan <contract.rs> [--md] [--json] [--attest]
import { readFileSync } from "node:fs";
import { scanSource, toMarkdown, reportHash } from "./scanner.mjs";

const [cmd, file, ...flags] = process.argv.slice(2);
if (cmd !== "scan" || !file) {
  console.error("Usage: node src/cli.mjs scan <contract.rs> [--md] [--json] [--attest]");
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
