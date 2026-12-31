# DoraHacks submission — Stellar Hacks: Full Orbit (submitted 2026-12-16, build 54965; deadline extended to 2027-01-02 00:00 WIB — do not resubmit/edit without Pejuang approval)

**Project name:** Soroban Sentinel

**Tagline:** Security scanner + on-chain audit attestation for Soroban contracts.

**Description:**
Stellar shipped ZK, agent payments, RWAs and cross-chain rails in 2026, but
Soroban developers still deploy without a fast, Soroban-specific security
check. Soroban Sentinel scans a contract with 19 deterministic detectors for
the bug classes that actually drain or brick Soroban contracts — missing,
wrong-address or too-late `require_auth` (SS001/SS014 critical, SS015
high), token movement without authorization, unguarded
`initialize`/`set_admin`/`upgrade`, discarded `try_invoke_contract`
results, storage writes without TTL extension, balance/admin values in
expiring temporary storage (SS016), caller-supplied token addresses
trusted for transfer + balance credit (SS017 fake-token attack),
truncating `as u32/u64/usize` value casts (SS018), ledger
sequence/timestamp used as randomness (SS019), unchecked amount arithmetic and
`i128` positivity, unbounded loops over caller-supplied collections,
panic paths — scores it 0–100 with a grade,
emits text/JSON/Markdown reports with file:line and a concrete fix per
finding, and anchors the report hash + score in a Soroban registry contract
on Stellar testnet, so the audit trail is publicly verifiable instead of a
PDF you have to trust. Re-running the open-source scanner on the same source
reproduces the hash; `verify(hash, score)` on-chain confirms it was anchored.

Proof it works: our intentionally vulnerable vault scores 0/100 (13 findings,
3 critical); the hardened version scores 88/100. We scanned the official
`stellar/soroban-examples` token (76/B) and atomic_swap (64/C) contracts —
that pass found and fixed a false positive in our own SS002 detector, and
re-scans with all 16 detectors (2026-12-26) and all 19 detectors
(2026-12-30) left both scores, findings, and report hashes unchanged
(docs/REAL-SCANS.md, with reproduction commands). The
registry dogfoods Sentinel: its self-scan initially flagged SS005, we fixed
it, re-scanned 100/100 A, redeployed and re-seeded.

**Repo:** https://github.com/lusiana27/soroban-sentinel
**How to run:** `npm install && npm run demo` · tests `npm test` (19/19) ·
web UI `npm run ui` → http://localhost:4173/web/ (same scanner module,
client-side, code never leaves the page)
**Video:** `docs/soroban-sentinel-demo.mp4` in repo (2:00, subtitled)

**On Stellar (testnet):**
- Registry contract: `CDR4DIHJUJ4OATLNWYIXF5P24SNENYY6ZO4BNO6NMQ7IFADQ6NX5XZ4F`
  https://stellar.expert/explorer/testnet/contract/CDR4DIHJUJ4OATLNWYIXF5P24SNENYY6ZO4BNO6NMQ7IFADQ6NX5XZ4F
- Registry upload tx `1bd0b2e75b15bcd1f9a50843dbcf428e26397d03e970e32bfb8ced1d40fda0c1`,
  create tx `de8a24ee07b3eec4a0c91adc27b0b509974d33589c4bf7e3154568fc1d6c18da`
- 4 seeded attestations verified live: safe-vault 88/B, soroban-examples
  token 76/B, atomic_swap 64/C, registry self-scan 100/A
  (`verify(safe-vault,88)=true`, `verify(safe-vault,87)=false`)
- First attestation tx `ce45884401e337823ecb6d889663d7e16097f705d2bf3e53a7467b978bc357cb`
  (Horizon testnet, ledger 6248034)

**Honest status:** scanner/scoring/reports/web UI/registry contract working
and tested (19/19 JS + 2/2 Rust). Not yet: full Rust AST parsing
(brace-counting entry-point extraction), mainnet attestation. A scanner is a
first pass, not a replacement for a human audit.

## Rules re-verified live 16 Dec 2026 (official DoraHacks page fetch still
405; three independent mirrors crawled 14–16 Dec agree, no changes)
- Pool $10,000 XLM top 10: 3000/2000/1250/1000/750/400×5, XLM at
  payment-day rate, 1 prize/project, fewer than 10 eligible → rest unawarded.
- Scoring /100: Working product 30, Innovation 25, Market fit 25,
  Code quality 20. Only work during hackathon scored.
- Requirements: public open-source repo + README (what/who/how to run,
  honest WIP), runs on Stellar testnet OR mainnet with contract IDs/tx
  hashes, clear run instructions or live link, demo video optional.
- Dates: submissions 14 Dec 16:00 UTC – **29 Dec 20:00 UTC 2026
  (= 30 Dec 03:00 WIB)**. Plan: submit by 28 Dec.
- Winners: payee ID+selfie check via Didit + W-9/W-8BEN within 14 days.
  18+, worldwide, no Indonesia exclusion found.
