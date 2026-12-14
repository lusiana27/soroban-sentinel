# DoraHacks submission draft — Stellar Hacks: Full Orbit
<!-- JANGAN submit sebelum Pejuang approve. Deadline 29 Des 2026 20:00 UTC. -->

**Project name:** Soroban Sentinel

**Tagline:** Security scanner + on-chain audit attestation for Soroban contracts.

**Description:**
Stellar shipped ZK, agent payments, RWAs and cross-chain rails in 2026, but
Soroban developers still deploy without a fast, Soroban-specific security
check. Soroban Sentinel scans a contract with 10 detectors for the bug
classes that actually drain Soroban contracts — missing `require_auth`,
unguarded `initialize`/`set_admin`, token movement without authorization,
storage without TTL extension, unchecked amount arithmetic, panic paths —
scores it 0–100, and anchors the report hash + score on Stellar so the
audit trail is publicly verifiable, not a PDF you have to trust.

Demo: our intentionally vulnerable vault scores 0/100 (11 findings, 3
critical); the hardened version scores 88/100. The safe report is already
attested on testnet: tx
ce45884401e337823ecb6d889663d7e16097f705d2bf3e53a7467b978bc357cb.

**Repo:** https://github.com/lusiana27/soroban-sentinel (to be pushed)
**How to run:** `npm install && npm run demo` (tests: `npm test`)
**On Stellar:** testnet attestation tx above; attester
GDXBGATJSAZCZQWB6FJPDOPT7S2JYPKS5DB6FWNA4Y5Z2WHWMDB4ID7H
**Video:** optional per rules — record 2-min demo before submitting if time.
**Honest status:** scanner/scoring/reports/attestation working; AST parsing,
registry contract, mainnet, web UI are roadmap.

## Rules verified 14 Dec 2026 (mirror pages; official DoraHacks page fetch 405)
- Pool $10,000 XLM top 10: 3000/2000/1250/1000/750/400x5. XLM at payment-day rate, 1 prize/project.
- Scoring /100: Working product 30, Innovation 25, Market fit 25, Code quality 20. Only work during hackathon scored; ties → Working product.
- Requirements: public open-source repo + README (what/who/how to run, honest WIP), runs on Stellar testnet OR mainnet with contract IDs/tx hashes, clear run instructions or live link, demo video optional.
- Dates: submissions 14 Dec 16:00 UTC – 29 Dec 20:00 UTC 2026.
- Winners: payee ID+selfie check via Didit + W-9/W-8BEN within 14 days. 18+, worldwide (no Indonesia exclusion found; verify on official rules page before submit).
- Participants ~18 at 14 Dec (HackathonRadar), ~1 est. project — field still thin.
