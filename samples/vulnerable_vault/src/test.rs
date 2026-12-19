use super::*;
use soroban_sdk::{testutils::Address as _, token::StellarAssetClient};

/// The happy path works, which is exactly why these bugs get missed.
#[test]
fn deposit_then_withdraw() {
    let env = Env::default();
    env.mock_all_auths();
    let (admin, user) = (Address::generate(&env), Address::generate(&env));
    let token = env
        .register_stellar_asset_contract_v2(admin.clone())
        .address();
    StellarAssetClient::new(&env, &token).mint(&user, &500);
    let vault = VaultClient::new(&env, &env.register(Vault, ()));
    vault.init(&admin, &token);
    vault.deposit(&user, &500);
    assert_eq!(vault.shares_of(&user), 500);
    vault.withdraw(&user, &200);
    assert_eq!(vault.shares_of(&user), 300);
    assert_eq!(vault.admin(), Some(admin));
}
