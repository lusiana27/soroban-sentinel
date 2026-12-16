#![no_std]
// Hardened counterpart: auth, init guard, positivity + checked math, TTL, events.
use soroban_sdk::{contract, contractimpl, symbol_short, token, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address, token: Address) {
        if env.storage().instance().has(&"admin") {
            panic!("already initialized");
        }
        env.storage().instance().set(&"admin", &admin);
        env.storage().instance().set(&"token", &token);
        env.storage().instance().extend_ttl(1000, 10000);
    }

    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let token: Address = env.storage().instance().get(&"token").expect("token set");
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
        let bal: i128 = env.storage().persistent().get(&from).unwrap_or(0);
        let new_bal = bal.checked_add(amount).expect("overflow");
        env.storage().persistent().set(&from, &new_bal);
        env.storage().persistent().extend_ttl(&from, 1000, 10000);
        env.events().publish((symbol_short!("deposit"), from), amount);
    }

    pub fn withdraw(env: Env, from: Address, amount: i128) {
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let bal: i128 = env.storage().persistent().get(&from).unwrap_or(0);
        let new_bal = bal.checked_sub(amount).expect("insufficient");
        env.storage().persistent().set(&from, &new_bal);
        let token: Address = env.storage().instance().get(&"token").expect("token set");
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &from, &amount);
        env.events().publish((symbol_short!("withdraw"), from), amount);
    }
}
