#![no_std]
//! Soroban Sentinel attestation registry.
//!
//! Anyone can anchor a Sentinel report hash on-chain: `attest` records
//! (report_hash, score, grade, attester, ledger timestamp) under a
//! monotonically increasing id and indexes it by hash, so a judge, user or
//! auditor can later call `get_by_hash` / `verify` and check *which*
//! report existed and *when* — without trusting the auditor's word.
//!
//! Honest scope: the registry proves existence + integrity of a report
//! hash at a ledger time. It does not prove the scan itself was correct;
//! re-running the open-source scanner on the same source reproduces the
//! hash, which is the verification story.
use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env, String, Symbol, Vec};

#[contracttype]
#[derive(Clone)]
pub struct Attestation {
    pub id: u64,
    pub report_hash: BytesN<32>,
    pub score: u32,
    pub grade: String,
    pub attester: Address,
    pub timestamp: u64,
    pub subject: String,
}

#[contracttype]
enum DataKey {
    Count,
    ById(u64),
    ByHash(BytesN<32>),
}

#[contract]
pub struct SentinelRegistry;

#[contractimpl]
impl SentinelRegistry {
    /// Anchor a report hash. The attester must authorize, so entries are
    /// attributable. Re-attesting the same hash is rejected: the first
    /// anchor is the canonical timestamp.
    pub fn attest(
        env: Env,
        attester: Address,
        report_hash: BytesN<32>,
        score: u32,
        grade: String,
        subject: String,
    ) -> u64 {
        attester.require_auth();
        assert!(score <= 100, "score out of range");
        let hash_key = DataKey::ByHash(report_hash.clone());
        assert!(
            !env.storage().persistent().has(&hash_key),
            "report already attested"
        );
        let id: u64 = env.storage().instance().get(&DataKey::Count).unwrap_or(0);
        let entry = Attestation {
            id,
            report_hash,
            score,
            grade,
            attester: attester.clone(),
            timestamp: env.ledger().timestamp(),
            subject,
        };
        env.storage().persistent().set(&DataKey::ById(id), &entry);
        env.storage().persistent().set(&hash_key, &id);
        env.storage().instance().set(&DataKey::Count, &(id + 1));
        // Keep the index alive: bump TTLs on every write so attestations
        // are not archived out from under verifiers.
        env.storage().instance().extend_ttl(100_000, 200_000);
        env.storage()
            .persistent()
            .extend_ttl(&DataKey::ById(id), 100_000, 200_000);
        env.storage()
            .persistent()
            .extend_ttl(&hash_key, 100_000, 200_000);
        env.events().publish(
            (Symbol::new(&env, "attested"), attester),
            (id, entry.score),
        );
        id
    }

    pub fn count(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Count).unwrap_or(0)
    }

    pub fn get(env: Env, id: u64) -> Option<Attestation> {
        env.storage().persistent().get(&DataKey::ById(id))
    }

    pub fn get_by_hash(env: Env, report_hash: BytesN<32>) -> Option<Attestation> {
        let id: u64 = env.storage().persistent().get(&DataKey::ByHash(report_hash))?;
        env.storage().persistent().get(&DataKey::ById(id))
    }

    /// True iff this exact hash was anchored with this exact score.
    pub fn verify(env: Env, report_hash: BytesN<32>, score: u32) -> bool {
        match Self::get_by_hash(env, report_hash) {
            Some(entry) => entry.score == score,
            None => false,
        }
    }

    /// Most recent `limit` attestations, newest first (for the UI index).
    pub fn recent(env: Env, limit: u32) -> Vec<Attestation> {
        let total = Self::count(env.clone());
        let mut out = Vec::new(&env);
        let mut i = total;
        while i > 0 && out.len() < limit {
            i -= 1;
            if let Some(entry) = Self::get(env.clone(), i) {
                out.push_back(entry);
            }
        }
        out
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    #[test]
    fn attest_and_verify() {
        let env = Env::default();
        env.mock_all_auths();
        let id = env.register(SentinelRegistry, ());
        let client = SentinelRegistryClient::new(&env, &id);
        let attester = Address::generate(&env);
        let hash = BytesN::from_array(&env, &[7u8; 32]);
        let entry_id = client.attest(
            &attester,
            &hash,
            &88,
            &String::from_str(&env, "B"),
            &String::from_str(&env, "examples/safe-vault"),
        );
        assert_eq!(entry_id, 0);
        assert_eq!(client.count(), 1);
        assert!(client.verify(&hash, &88));
        assert!(!client.verify(&hash, &87));
        let got = client.get_by_hash(&hash).unwrap();
        assert_eq!(got.score, 88);
        assert_eq!(client.recent(&10).len(), 1);
    }

    #[test]
    #[should_panic(expected = "report already attested")]
    fn duplicate_hash_rejected() {
        let env = Env::default();
        env.mock_all_auths();
        let id = env.register(SentinelRegistry, ());
        let client = SentinelRegistryClient::new(&env, &id);
        let attester = Address::generate(&env);
        let hash = BytesN::from_array(&env, &[9u8; 32]);
        client.attest(&attester, &hash, &10, &String::from_str(&env, "F"), &String::from_str(&env, "a"));
        client.attest(&attester, &hash, &10, &String::from_str(&env, "F"), &String::from_str(&env, "a"));
    }
}
