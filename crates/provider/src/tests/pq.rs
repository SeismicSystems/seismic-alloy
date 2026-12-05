//! Post-quantum suite: the signed tests under post-quantum signing, and what only a
//! post-quantum node has.
//!
//! Seismic has one post-quantum scheme, ML-DSA-65 (`PqSigner::from_seed`, or
//! `SeismicWallet::from_pq_seed`). It signs `0x01`, `0x02` and `0x4A`, the latter as raw RLP or
//! as EIP-712 typed data.
//!
//! None of this suite can pass against a node that predates ML-DSA-65 signatures.

use crate::tests::{SigningMethod, SANVIL_PATH};
use alloy_network::NetworkWallet;
use alloy_node_bindings::Anvil;
use alloy_primitives::U256;
use alloy_provider::Provider;
use seismic_alloy_network::foundry::SeismicFoundry;

mod ml_dsa_65 {
    signing_method_tests!(crate::tests::SigningMethod::MlDsa65);
}

/// A post-quantum node funds the ML-DSA-65 accounts seeded from its dev keys. Every test of this
/// suite pays for gas from one of them.
#[tokio::test]
async fn test_dev_accounts_are_funded() {
    let anvil = Anvil::at(SANVIL_PATH).spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    for index in 0..anvil.keys().len() {
        let wallet = SigningMethod::MlDsa65.wallet(&anvil, index);
        let account = NetworkWallet::<SeismicFoundry>::default_signer_address(&wallet);
        let balance = provider.get_balance(account).await.unwrap();
        assert_ne!(balance, U256::ZERO, "ML-DSA-65 dev account {index} ({account}) has no funds");
    }
}
