# Soroban Sentinel

**A security scanner + on-chain audit attestation tool for Soroban smart contracts.**
Built for Stellar Hacks: Full Orbit (Dec 2026).

## ▶ Try it live (30 seconds, no install, no wallet)

**[Open the live scanner](https://raw.githack.com/lusiana27/soroban-sentinel/main/web/index.html)**
— it loads the vulnerable vault and scans it immediately (0/100, 13 findings).
Click **Load safe vault** for the contrast (88/100), or paste/open your own
`.rs` contract. Everything runs in your browser; your code never leaves the page.

- 🎬 [2-minute demo video](docs/soroban-sentinel-demo.mp4)
- ⛓️ [On-chain attestation tx (testnet)](https://stellar.expert/explorer/testnet/tx/ce45884401e337823ecb6d889663d7e16097f705d2bf3e53a7467b978bc357cb)
- 📄 [Real public-contract scans](docs/REAL-SCANS.md) · [Registry contract](docs/REGISTRY.md)

Stellar shipped ZK, agent payments, RWAs and three cross-chain rails in 2026 —
but Soroban developers still have no fast, Soroban-specific security check
before deploying. Generic Rust linters don't know that a state-mutating entry
point without `require_auth` is a critical, that archived storage silently
bricks a contract, or that an unguarded `initialize` hands over admin.
Soroban Sentinel does.

## What it does

1. **Scans** a Soroban Rust contract with 14 deterministic detectors tuned to
   Soroban bug classes:
   - SS001 state-mutating entry point without `require_auth` (critical)
   - SS014 `require_auth` on a caller-supplied address in admin/upgrade path
     instead of the stored admin → self-authorizing takeover (critical)
   - SS002 token transfer/mint/burn without authorization (high)
   - SS003 `initialize` without one-time guard → re-initialization (high)
   - SS007 unguarded `upgrade`/`set_admin` (high)
   - SS012 `try_invoke_contract` result discarded → callee failure ignored (high)
   - SS004 panic paths (`unwrap`/`panic!`) in entry points (medium)
   - SS005 storage writes without `extend_ttl` (medium)
   - SS006 unchecked arithmetic on amounts/balances (medium)
   - SS008 cross-contract balance/price values trusted blindly (medium)
   - SS011 `i128` amount parameter without positivity check (medium)
   - SS013 unbounded loop over caller-supplied `Vec`/`Map`/count → budget DoS (medium)
   - SS009 ledger timestamp gating value decisions (low)
   - SS010 no events for state changes (low)
2. **Scores** the contract 0–100 with a grade, and emits text / JSON /
   Markdown reports with file:line, detail, and a concrete fix per finding.
3. **Attests** the report on Stellar: the SHA-256 report hash + score are
   anchored in the **Sentinel registry contract** on testnet
   (`CDR4DIHJUJ4OATLNWYIXF5P24SNENYY6ZO4BNO6NMQ7IFADQ6NX5XZ4F`,
   see [docs/REGISTRY.md](docs/REGISTRY.md)), so anyone can call
   `verify(hash, score)` and check which report was produced and when —
   an audit trail judges and users can check without trusting the auditor.
   Real public-contract scans are in [docs/REAL-SCANS.md](docs/REAL-SCANS.md).

## How to run

```bash
npm install
npm test          # 11 tests (+ 2 Rust registry tests: cargo test in contracts/registry)
npm run ui        # web UI at http://localhost:4173/web/
npm run demo      # scans the vulnerable vs safe example vaults
node src/cli.mjs scan path/to/contract.rs          # text report
node src/cli.mjs scan path/to/contract.rs --md     # markdown report
node src/cli.mjs scan path/to/contract.rs --json   # JSON report
node src/cli.mjs scan path/to/contract.rs --attest # + anchor hash on testnet
```

No environment variables, no secrets. `--attest` uses a throwaway
friendbot-funded testnet account.

## Demo result

| Contract | Score | Findings |
|---|---|---|
| `examples/vulnerable-vault` | **0/100 (F)** | 13 (3 critical, 4 high, 5 medium, 1 low) |
| `examples/safe-vault` | **88/100 (B)** | 1 medium |

**Live testnet attestation** of the safe-vault report
(hash `b7895296…074b`, score 88/100 grade B):

- Tx: `ce45884401e337823ecb6d889663d7e16097f705d2bf3e53a7467b978bc357cb`
- Explorer: https://stellar.expert/explorer/testnet/tx/ce45884401e337823ecb6d889663d7e16097f705d2bf3e53a7467b978bc357cb
- Attester account: `GDXBGATJSAZCZQWB6FJPDOPT7S2JYPKS5DB6FWNA4Y5Z2WHWMDB4ID7H`
- Verified successful on Horizon testnet, ledger 6248034, 2026-12-14T15:57:03Z.

## Who it's for

Soroban developers pre-deploy, hackathon teams shipping fast, auditors who
want a reproducible first pass, and protocols that want a public,
timestamped security posture instead of a PDF nobody can verify.

## Honest status / roadmap

Working now: scanner (14 detectors), scoring, three report formats, a
browser UI (`npm run ui`) that runs the exact same scanner module
client-side, and a Soroban attestation-registry contract live on testnet
with 4 seeded, verified attestations ([docs/REGISTRY.md](docs/REGISTRY.md)).
Real scans of the official `stellar/soroban-examples` token and atomic_swap
contracts are in [docs/REAL-SCANS.md](docs/REAL-SCANS.md) — that pass found
and fixed a false positive in SS002. Tests: 11/11 JS + 2/2 Rust.
Demo video (2 min, subtitled): [docs/soroban-sentinel-demo.mp4](docs/soroban-sentinel-demo.mp4).
Not yet: full Rust AST parsing (entry-point extraction is brace-counting),
mainnet attestation. A scanner is a first pass, not a replacement for a
human audit — Sentinel says so in every report.

## License

MIT
