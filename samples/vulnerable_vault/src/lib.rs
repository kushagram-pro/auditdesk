#![no_std]
//! A savings vault that is vulnerable on purpose. See README.md.

#[cfg(test)]
mod test;

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, Env, MuxedAddress,
};

const FEE_BPS: i128 = 30;

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Token,
    Shares(Address),
    LockedUntil(Address),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VaultError {
    BadAmount = 1,
    NotEnoughShares = 2,
    Locked = 3,
    NotReady = 4,
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    /// Sets the admin and the token the vault holds.
    pub fn init(env: Env, admin: Address, token: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
    }

    /// Hands the vault to a new admin.
    pub fn set_admin(env: Env, new_admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    /// Puts tokens in and credits shares one to one.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<(), VaultError> {
        from.require_auth();
        if amount <= 0 {
            return Err(VaultError::BadAmount);
        }
        token(&env)?.transfer(
            &from,
            MuxedAddress::from(env.current_contract_address()),
            &amount,
        );
        set_shares(&env, &from, shares(&env, &from) + amount);
        Ok(())
    }

    /// Burns shares and pays the tokens out, unless the owner locked them.
    pub fn withdraw(env: Env, owner: Address, amount: i128) -> Result<(), VaultError> {
        owner.require_auth();
        if amount <= 0 {
            return Err(VaultError::BadAmount);
        }
        let until: u64 = env
            .storage()
            .temporary()
            .get(&DataKey::LockedUntil(owner.clone()))
            .unwrap_or(0);
        if env.ledger().timestamp() < until {
            return Err(VaultError::Locked);
        }
        let held = shares(&env, &owner);
        if held < amount {
            return Err(VaultError::NotEnoughShares);
        }
        set_shares(&env, &owner, held - amount);
        token(&env)?.transfer(&env.current_contract_address(), &owner, &amount);
        Ok(())
    }

    /// Moves shares to somebody else without touching the tokens.
    pub fn transfer_shares(
        env: Env,
        from: Address,
        to: Address,
        amount: i128,
    ) -> Result<(), VaultError> {
        from.require_auth();
        let held = shares(&env, &from);
        if held < amount {
            return Err(VaultError::NotEnoughShares);
        }
        set_shares(&env, &from, held - amount);
        set_shares(&env, &to, shares(&env, &to) + amount);
        Ok(())
    }

    /// Promises not to withdraw before `until` (unix time).
    pub fn lock(env: Env, owner: Address, until: u64) {
        owner.require_auth();
        env.storage()
            .temporary()
            .set(&DataKey::LockedUntil(owner), &until);
    }

    /// The fee that would be charged on `amount`.
    pub fn quote_fee(_env: Env, amount: i128) -> i128 {
        amount * FEE_BPS / 10_000
    }

    pub fn shares_of(env: Env, owner: Address) -> i128 {
        shares(&env, &owner)
    }

    pub fn admin(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Admin)
    }
}

fn token(env: &Env) -> Result<token::TokenClient<'_>, VaultError> {
    let id: Address = env
        .storage()
        .instance()
        .get(&DataKey::Token)
        .ok_or(VaultError::NotReady)?;
    Ok(token::TokenClient::new(env, &id))
}

fn shares(env: &Env, owner: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::Shares(owner.clone()))
        .unwrap_or(0)
}

fn set_shares(env: &Env, owner: &Address, amount: i128) {
    env.storage()
        .persistent()
        .set(&DataKey::Shares(owner.clone()), &amount);
}
