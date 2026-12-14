#![no_std]
// INTENTIONALLY VULNERABLE demo contract — do not deploy with real funds.
use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address, token: Address) {
        env.storage().instance().set(&"admin", &admin);
        env.storage().instance().set(&"token", &token);
    }

    pub fn deposit(env: Env, from: Address, amount: i128) {
        let token: Address = env.storage().instance().get(&"token").unwrap();
        token::Client::new(&env, &token).transfer(&from, &env.current_contract_address(), &amount);
        let bal: i128 = env.storage().persistent().get(&from).unwrap_or(0);
        env.storage().persistent().set(&from, &(bal + amount));
    }

    pub fn withdraw(env: Env, to: Address, amount: i128) {
        let token: Address = env.storage().instance().get(&"token").unwrap();
        token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);
    }

    pub fn set_admin(env: Env, new_admin: Address) {
        env.storage().instance().set(&"admin", &new_admin);
    }
}
