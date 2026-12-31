# Real public-contract scans

Sentinel run against real public Soroban code, not just our examples.
Sources are from `stellar/soroban-examples` (official examples repo),
scanned as single files. The original pass (2026-12-16) anchored both
reports in the testnet registry (see REGISTRY.md, ids 1–2).

## Re-scan with all 19 detectors (2026-12-30)

After SS017 (caller-supplied token address trusted for transfer + balance
credit — fake-token attack), SS018 (truncating `as u32/u64/usize` value
cast), and SS019 (ledger sequence/timestamp used as randomness) were
added, both contracts were re-fetched from `stellar/soroban-examples` at
the same commit `2c482d3eafba836731fcde04569bf07aeac0aeaa` and re-scanned
with the full 19-detector set. **Scores, findings, and report hashes are
unchanged** (token 76/B, hash `238ead45…cb5c`; atomic_swap 64/C, hash
`8db83437…7976c6`) — none of the three new detectors fires, and manual
triage confirms that is correct, not a miss:

- token: no entry point takes a token/asset address parameter or builds a
  token client from one (it *is* the token), no value variable is cast
  `as u32/u64/usize`, and the ledger is never read for randomness — no
  SS017/SS018/SS019.
- atomic_swap: `swap` does take `token_a`/`token_b` addresses and the
  private `move_token` helper builds `token::Client::new(env, token)`,
  but the contract writes no storage and credits no internal balance —
  both parties authorize the exact token/amount pairs via
  `require_auth_for_args`, so there is no fake-token credit to steal and
  SS017 correctly stays silent. No truncating value cast and no ledger
  randomness either — no SS018/SS019.

The demo vaults are likewise unchanged: vulnerable-vault 0/100 (13
findings), safe-vault 88/100 (1 finding), attested safe-vault hash
`b7895296…074b` intact.

## Re-scan with all 16 detectors (2026-12-26)

After SS015 (auth too late) and SS016 (balance/admin/owner in temporary
storage) shipped on 2026-12-25, both contracts were re-fetched from
`stellar/soroban-examples` at commit
`2c482d3eafba836731fcde04569bf07aeac0aeaa` and re-scanned with the full
16-detector set. **Scores and findings are unchanged** — neither new
detector fires on either contract, and manual triage confirms that is
correct, not a miss:

- token: every entry point calls `require_auth` before any storage write
  or balance change (e.g. `mint` authorizes the stored admin at line 55,
  before `receive_balance` at line 61), so no SS015. The only temporary
  storage use is allowances (read at line 80; written in the sibling
  `allowance.rs`), which is exactly what temporary storage is for — no
  balance/admin/owner value lives there, so no SS016.
- atomic_swap: both parties `require_auth_for_args` (lines 39–44) before
  any `move_token` call (lines 47–48), so no SS015. It writes no storage
  at all, so no SS016.

Reproduce it exactly (the report hash covers the file label, so keep the
paths as shown):

```bash
git clone https://github.com/stellar/soroban-examples
cd soroban-examples && git checkout 2c482d3eafba836731fcde04569bf07aeac0aeaa
node /path/to/soroban-sentinel/src/cli.mjs scan token/src/contract.rs
node /path/to/soroban-sentinel/src/cli.mjs scan atomic_swap/src/lib.rs
```

That yields report hashes `238ead45…cb5c` (token) and `8db83437…7976c6`
(atomic_swap) with the findings below. The hashes anchored on testnet on
2026-12-16 (`52257759…8f`, `9fdc4f2b…818`) came from the original run's
local file labels; the score and finding set they anchor are identical
to this re-scan.

## token (`token/src/contract.rs`, 201 lines) — 76/100 B

- SS004 medium: panic path in `__constructor` (line 39)
- SS011 medium: `mint` i128 amount without positivity check (line 52)
- Anchored report hash `5225775989445c84d44506963cb484134323829443d465c1713ea0cf4a7aa28f`

Triage: both are review prompts, not proven vulnerabilities — `mint`
does call `check_nonnegative_amount(amount)` (line 53), a helper defined
in a sibling file that a single-file scan cannot see, and amount checks
also live in the balance helpers. That limitation is stated, not hidden.

## atomic_swap (`atomic_swap/src/lib.rs`, 77 lines) — 64/100 C

- SS004 medium ×2: explicit `panic!` price guards in `swap` (lines 30, 33)
- SS006 medium: unchecked arithmetic in `move_token` (line 73)
- Anchored report hash `9fdc4f2b5c121a5fefae733c58f17cc00cfe927151932f60325a1421a3b21818`

Triage: the panics are intentional precondition guards. This scan also
exposed a real Sentinel false positive — SS002 originally flagged the
private `move_token` helper three times although both parties authorize
in the calling `swap`. SS002 now suppresses private helpers covered by an
authorized caller, with a regression test; atomic_swap went 0/F → 64/C and
the safe-vault attested hash is unchanged.
