import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { scanSource, reportHash, extractFunctions } from "../src/scanner.mjs";
import { sha256Hex } from "../src/sha256.mjs";

const vuln = readFileSync(new URL("../examples/vulnerable-vault/src/lib.rs", import.meta.url), "utf8");
const safe = readFileSync(new URL("../examples/safe-vault/src/lib.rs", import.meta.url), "utf8");

test("extracts public entry points", () => {
  const fns = extractFunctions(vuln).filter((f) => f.isPublic);
  assert.deepEqual(fns.map((f) => f.name), ["initialize", "deposit", "withdraw", "set_admin"]);
});

test("vulnerable vault: critical/high findings, low score", () => {
  const r = scanSource(vuln, "vuln.rs");
  const ids = new Set(r.findings.map((f) => f.id));
  assert.ok(ids.has("SS001"), "missing require_auth");
  assert.ok(ids.has("SS002"), "unauthenticated transfer");
  assert.ok(ids.has("SS003"), "re-initialization");
  assert.ok(ids.has("SS007"), "unguarded set_admin");
  assert.ok(r.score < 35, `score ${r.score} should be failing`);
});

test("safe vault scores far higher than vulnerable", () => {
  const a = scanSource(vuln, "vuln.rs");
  const b = scanSource(safe, "safe.rs");
  assert.ok(b.score > a.score + 40, `safe ${b.score} vs vuln ${a.score}`);
  assert.ok(!b.findings.some((f) => f.severity === "critical"));
});

const hasId = (src, id) => scanSource(src, "snippet.rs").findings.some((f) => f.id === id);

test("SS011 flags i128 amount without positivity check, passes with guard", () => {
  const bad = `
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
    }`;
  const good = `
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
    }`;
  assert.ok(hasId(bad, "SS011"));
  assert.ok(!hasId(good, "SS011"));
});

test("SS012 flags discarded try_invoke_contract result, passes when handled", () => {
  const bad = `
    pub fn call(env: Env, target: Address) {
        let _ = env.try_invoke_contract::<(), soroban_sdk::Error>(&target, &symbol_short!("ping"), vec![&env]);
    }`;
  const good = `
    pub fn call(env: Env, target: Address) {
        let res = env.try_invoke_contract::<(), soroban_sdk::Error>(&target, &symbol_short!("ping"), vec![&env]);
        if res.is_err() { panic!("callee failed"); }
    }`;
  assert.ok(hasId(bad, "SS012"));
  assert.ok(!hasId(good, "SS012"));
});

test("SS013 flags unbounded loop over caller Vec, passes with length cap", () => {
  const bad = `
    pub fn distribute(env: Env, recipients: Vec<Address>) {
        for r in recipients.iter() {
            env.storage().persistent().set(&r, &1i128);
        }
    }`;
  const good = `
    pub fn distribute(env: Env, recipients: Vec<Address>) {
        assert!(recipients.len() <= 100, "too many recipients");
        for r in recipients.iter() {
            env.storage().persistent().set(&r, &1i128);
        }
    }`;
  assert.ok(hasId(bad, "SS013"));
  assert.ok(!hasId(good, "SS013"));
});

test("SS014 flags require_auth on parameter in set_admin, passes with stored admin", () => {
  const bad = `
    pub fn set_admin(env: Env, new_admin: Address) {
        new_admin.require_auth();
        env.storage().instance().set(&"admin", &new_admin);
    }`;
  const good = `
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&"admin").expect("admin set");
        admin.require_auth();
        env.storage().instance().set(&"admin", &new_admin);
    }`;
  assert.ok(hasId(bad, "SS014"));
  assert.ok(!hasId(good, "SS014"));
});

test("new detectors: vulnerable vault trips SS011, safe vault trips none of SS011-SS014", () => {
  const vulnIds = new Set(scanSource(vuln, "vuln.rs").findings.map((f) => f.id));
  assert.ok(vulnIds.has("SS011"), "vuln deposit/withdraw lack positivity checks");
  const safeIds = new Set(scanSource(safe, "safe.rs").findings.map((f) => f.id));
  for (const id of ["SS011", "SS012", "SS013", "SS014"]) {
    assert.ok(!safeIds.has(id), `safe vault must not trip ${id}`);
  }
});

test("report hash is deterministic and content-bound", () => {
  const r1 = scanSource(vuln, "vuln.rs");
  const r2 = scanSource(vuln, "vuln.rs");
  assert.equal(reportHash(r1), reportHash(r2));
  assert.notEqual(reportHash(r1), reportHash(scanSource(safe, "safe.rs")));
  assert.match(reportHash(r1), /^[0-9a-f]{64}$/);
});

test("pure-JS sha256 matches FIPS vectors and the attested safe-vault hash", () => {
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  // Hash anchored on Stellar testnet 2026-12-14 (tx ce458844…357cb): the
  // browser port must reproduce it bit-for-bit or the attestation breaks.
  const r = scanSource(safe, "examples/safe-vault/src/lib.rs");
  assert.equal(reportHash(r), "b78952960af78c0b43a5c2ac824a70b3b6dbd52d9f20d9ff389edc0f9dcc074b");
});

test("SS002: private helper covered by authorized caller is not flagged", () => {
  const src = `
    pub fn swap(env: Env, a: Address) {
        a.require_auth();
        move_token(&env, &a);
    }
    fn move_token(env: &Env, from: &Address) {
        token.transfer(from, from, &1);
    }`;
  const ids = scanSource(src, "swap.rs").findings.map((f) => f.id);
  assert.ok(!ids.includes("SS002"));
  const bare = `pub fn go(env: Env) { token.transfer(&env, &env, &1); }`;
  assert.ok(scanSource(bare, "bare.rs").findings.some((f) => f.id === "SS002"));
});

test("SS015 flags require_auth after mutation, passes when auth is first", () => {
  const bad = `
    pub fn withdraw(env: Env, from: Address, amount: i128) {
        env.storage().persistent().set(&from, &0i128);
        from.require_auth();
    }`;
  const good = `
    pub fn withdraw(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().persistent().set(&from, &0i128);
    }`;
  assert.ok(hasId(bad, "SS015"));
  assert.ok(!hasId(good, "SS015"));
  // No auth at all stays SS001's job, not double-reported as SS015.
  assert.ok(!hasId(bad.replace("from.require_auth();", ""), "SS015"));
});

test("SS016 flags balance/admin in temporary storage, allows allowance-style use", () => {
  const bad = `
    pub fn deposit(env: Env, from: Address, balance: i128) {
        env.storage().temporary().set(&from, &balance);
    }`;
  const ok = `
    pub fn approve(env: Env, from: Address, spender: Address, amount: i128) {
        env.storage().temporary().set(&(from, spender), &amount);
    }`;
  assert.ok(hasId(bad, "SS016"));
  assert.ok(!hasId(ok, "SS016"));
});

test("SS015/SS016 do not change the demo scores or the attested hash", () => {
  const a = scanSource(vuln, "examples/vulnerable-vault/src/lib.rs");
  const b = scanSource(safe, "examples/safe-vault/src/lib.rs");
  assert.equal(a.score, 0); assert.equal(a.findings.length, 13);
  assert.equal(b.score, 88); assert.equal(b.findings.length, 1);
  assert.equal(reportHash(b), "b78952960af78c0b43a5c2ac824a70b3b6dbd52d9f20d9ff389edc0f9dcc074b");
});

test("SS017 flags caller-supplied token trusted for transfer+credit, passes with stored token", () => {
  const bad = `
    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0);
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
        env.storage().persistent().set(&from, &amount);
    }`;
  const goodStored = `
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0);
        let token: Address = env.storage().instance().get(&"token").unwrap();
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
        env.storage().persistent().set(&from, &amount);
    }`;
  const goodCompared = `
    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0);
        let stored: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        assert!(token == stored, "wrong token");
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
        env.storage().persistent().set(&from, &amount);
    }`;
  assert.ok(hasId(bad, "SS017"));
  assert.ok(!hasId(goodStored, "SS017"));
  assert.ok(!hasId(goodCompared, "SS017"));
});

test("SS018 flags truncating cast on value variables, ignores other casts", () => {
  const bad = `
    pub fn quote(env: Env, amount: i128, total_supply: i128) -> u64 {
        let capped = amount as u64;
        let supply32 = total_supply as u32;
        capped
    }`;
  const ok = `
    pub fn quote(env: Env, amount: i128, items: Vec<Address>) -> u64 {
        let n = items.len() as u64;
        let checked = u64::try_from(amount).unwrap_or(0);
        n + checked
    }`;
  assert.ok(hasId(bad, "SS018"));
  assert.ok(!hasId(ok, "SS018"));
});

test("SS019 flags ledger sequence/timestamp as randomness, allows deadline use", () => {
  const badModulo = `
    pub fn draw_winner(env: Env, participants: Vec<Address>) -> Address {
        let idx = env.ledger().sequence() % participants.len();
        participants.get(idx).unwrap()
    }`;
  const badDerived = `
    pub fn pick(env: Env, n: u32) -> u32 {
        let seed = env.ledger().timestamp();
        (seed % n as u64) as u32
    }`;
  const okDeadline = `
    pub fn claim(env: Env, deadline: u64) {
        if env.ledger().timestamp() > deadline { panic!("expired"); }
    }`;
  assert.ok(hasId(badModulo, "SS019"));
  assert.ok(hasId(badDerived, "SS019"));
  assert.ok(!hasId(okDeadline, "SS019"));
});

test("SS017-SS019 do not change the demo scores or the attested hash", () => {
  const a = scanSource(vuln, "examples/vulnerable-vault/src/lib.rs");
  const b = scanSource(safe, "examples/safe-vault/src/lib.rs");
  assert.equal(a.score, 0); assert.equal(a.findings.length, 13);
  assert.equal(b.score, 88); assert.equal(b.findings.length, 1);
  for (const id of ["SS017", "SS018", "SS019"]) {
    assert.ok(!a.findings.some((f) => f.id === id), `vuln must not trip ${id}`);
    assert.ok(!b.findings.some((f) => f.id === id), `safe must not trip ${id}`);
  }
  assert.equal(reportHash(b), "b78952960af78c0b43a5c2ac824a70b3b6dbd52d9f20d9ff389edc0f9dcc074b");
});

test("CLI --fail-on is a CI gate: vulnerable exits 1, safe exits 0", async () => {
  const { execFileSync } = await import("node:child_process");
  const cli = new URL("../src/cli.mjs", import.meta.url).pathname;
  const run = (f) => {
    try {
      execFileSync(process.execPath, [cli, "scan", f, "--fail-on", "high"], { stdio: "pipe" });
      return 0;
    } catch (e) { return e.status; }
  };
  assert.equal(run(new URL("../examples/vulnerable-vault/src/lib.rs", import.meta.url).pathname), 1);
  assert.equal(run(new URL("../examples/safe-vault/src/lib.rs", import.meta.url).pathname), 0);
});
