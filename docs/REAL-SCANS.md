# Real public-contract scans (2026-12-16)

Sentinel run against real public Soroban code, not just our examples.
Sources fetched from `stellar/soroban-examples` (official examples repo),
scanned as single files, then anchored in the testnet registry
(see REGISTRY.md, ids 1–2).

## token (`token/src/contract.rs`, 201 lines) — 76/100 B

- SS004 medium: panic path in `__constructor` (line 39)
- SS011 medium: `mint` i128 amount without positivity check (line 52)
- Report hash `5225775989445c84d44506963cb484134323829443d465c1713ea0cf4a7aa28f`

Triage: both are review prompts, not proven vulnerabilities — the token
example checks amounts in balance helpers in sibling files, which a
single-file scan cannot see. That limitation is stated, not hidden.

## atomic_swap (`atomic_swap/src/lib.rs`) — 64/100 C

- SS004 medium ×2: explicit `panic!` price guards in `swap` (lines 30, 33)
- SS006 medium: unchecked arithmetic in `move_token` (line 73)
- Report hash `9fdc4f2b5c121a5fefae733c58f17cc00cfe927151932f60325a1421a3b21818`

Triage: the panics are intentional precondition guards. This scan also
exposed a real Sentinel false positive — SS002 originally flagged the
private `move_token` helper three times although both parties authorize
in the calling `swap`. SS002 now suppresses private helpers covered by an
authorized caller, with a regression test; atomic_swap went 0/F → 64/C and
the safe-vault attested hash is unchanged.
