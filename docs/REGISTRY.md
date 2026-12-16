# Attestation registry (Stellar testnet)

A real Soroban contract (`contracts/registry`, soroban-sdk 25) deployed on
Stellar **testnet** with a throwaway friendbot account — no real funds, no
user wallet.

- **Contract ID:** `CDR4DIHJUJ4OATLNWYIXF5P24SNENYY6ZO4BNO6NMQ7IFADQ6NX5XZ4F`
- Upload tx: `1bd0b2e75b15bcd1f9a50843dbcf428e26397d03e970e32bfb8ced1d40fda0c1`
- Create tx: `de8a24ee07b3eec4a0c91adc27b0b509974d33589c4bf7e3154568fc1d6c18da`
- Explorer: https://stellar.expert/explorer/testnet/contract/CDR4DIHJUJ4OATLNWYIXF5P24SNENYY6ZO4BNO6NMQ7IFADQ6NX5XZ4F

## Interface

| Function | What it does |
|---|---|
| `attest(attester, report_hash, score, grade, subject) -> id` | Anchors a report hash; attester must authorize; duplicate hash rejected so the first anchor is the canonical timestamp |
| `verify(report_hash, score) -> bool` | True iff that exact hash was anchored with that exact score |
| `get_by_hash(report_hash)` / `get(id)` | Full attestation record |
| `recent(limit)` / `count()` | Index for UIs and judges |

Honest scope: the registry proves a report hash existed at a ledger time
and who anchored it. It does not prove the scan was correct — re-running
this open-source scanner on the same source reproduces the hash, which is
the verification story.

## Seeded attestations (2026-12-16)

| id | Subject | Score | Report hash | Tx |
|---|---|---|---|---|
| 0 | examples/safe-vault | 88/B | `b7895296…074b` | `a89438ea…9dfe` |
| 1 | stellar/soroban-examples token | 76/B | `52257759…8f` | `bb44ec1a…80e9` |
| 2 | stellar/soroban-examples atomic_swap | 64/C | `9fdc4f2b…818` | `f67035a9…3ea` |
| 3 | contracts/registry (self-scan) | 100/A | `584d7d38…f81` | `c5c27e1c…7dd` |

Verified live after seeding: `verify(safe-vault hash, 88) = true`,
`verify(safe-vault hash, 87) = false`, `verify(registry self-scan, 100) = true`.
The registry dogfoods Sentinel: its own scan initially flagged SS005
(no `extend_ttl`); fixed, re-scanned 100/100 A, redeployed, re-seeded.

## Reproduce

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd contracts/registry
cargo test                                   # 2 tests
cargo build --release --target wasm32v1-none
cd ../..
node src/registry.mjs deploy contracts/registry/target/wasm32v1-none/release/sentinel_registry.wasm
node src/registry.mjs attest <contractId> <reportHashHex> <score> <grade> <subject>
node src/registry.mjs verify <contractId> <reportHashHex> <score>
node src/registry.mjs recent <contractId> 10
```
