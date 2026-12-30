//! Integration tests for SeismicSignedProvider and SeismicUnsignedProvider.
//!
//! All tests spawn a local sanvil (seismic-anvil) instance via `Anvil::at("sanvil").spawn()`.
//! Requires `sanvil` on PATH (can install via `sfoundryup`).
//!
//! ## Suites
//!
//! Tests that sign are written once, as bodies taking a `SigningMethod`, and run by two suites:
//! `classic` (`tests/classic.rs`, secp256k1 ECDSA) and `pq` (`tests/pq.rs`, ML-DSA-65). In each,
//! `transparent::*` tests use no calldata encryption and `shielded::*` tests need a node with an
//! ML-KEM-768 TEE key. Tests of the unsigned provider sign nothing and run once, here.
//!
//! ## Test sections
//!
//! 1. **Provider basics** — TEE pubkey, send tx, deploy contracts, seismic_call (signed & unsigned)
//! 2. **Seismic transactions** — send encrypted seismic tx, verify receipt type
//! 3. **Events** — WebSocket subscription for contract events
//! 4. **SeismicCallExt** — contract.method().seismic().call()/send(), security params
//! 5. **EIP-712** — contract.method().seismic().eip712().call()/send()
//! 6. **Provider-level _with variants** — seismic_call_with / seismic_send_with
//! 7. **with_params on builder path** — contract.method().seismic().with_params().call()/send()
//! 8. **Precompile E2E (via contract)** — EncryptedLogs contract exercising RNG + AES-GCM,
//!    cross-check with local decryption
//! 9. **Precompile regression** — RNG entropy varies per transaction
//! 10. **Calldata privacy** — seismic tx input encrypted in getTransaction, legacy tx visible
//! 11. **Gas estimation** — estimate_gas for contract calls
//! 12. **Direct precompile calls** — call each Mercury precompile (0x64-0x69) directly via
//!     eth_call: RNG, ECDH, HKDF, AES-GCM encrypt/decrypt, secp256k1 sign
//! 13. **Private storage enforcement** — SLOAD on private slot blocked, CLOAD via seismic_call
//!     works
#![cfg(test)]
#![allow(deprecated)] // Tests exercise deprecated .seismic() on ShieldedCallBuilder

use crate::{
    builder::SeismicSignedProvider,
    precompiles,
    test_utils::{
        get_rng_caller_deploy_bytecode, ContractTestContext, EncryptedLogs, FlaggedStorageTest,
        ISeismicCounter,
    },
    SeismicCallExt, SeismicProviderExt, ShieldedCallExt, SignedProviderExt,
};
use alloy_network::{ReceiptResponse, TransactionBuilder};
use alloy_node_bindings::{Anvil, AnvilInstance};
use alloy_primitives::{address, hex, keccak256, Address, Bytes, FixedBytes, TxKind, B256, U256};
use alloy_provider::{ext::AnvilApi, fillers::TxFiller, Provider, SendableTx};
use alloy_rpc_types_eth::Filter;
use alloy_signer_local::{coins_bip39::English, MnemonicBuilder, PrivateKeySigner};
use alloy_sol_types::{sol, SolEvent};
use futures_util::StreamExt;
use seismic_alloy_consensus::{SeismicReceiptEnvelope, ML_DSA_65_SIGNATURE_GAS};
use seismic_alloy_network::{
    fillers::{SeismicElementsFiller, SeismicGasFiller},
    foundry::{builder::seismic_foundry_tx_builder, SeismicFoundry},
    wallet::{PqSigner, SeismicWallet},
};
use seismic_alloy_rpc_types::SeismicTransactionRequest;

/// Path to local sanvil binary for local testing
const SANVIL_PATH: &str = "sanvil";
const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";

fn test_anvil() -> Anvil {
    Anvil::at(SANVIL_PATH).mnemonic(TEST_MNEMONIC)
}

// ========================================================================
// Signing methods — every test that signs is written once and run per method
// ========================================================================

/// How the wallet of a signed test signs.
///
/// The tests below that take one are bodies, not tests: [`signing_method_tests`] instantiates
/// them for one method, and the `classic` and `pq` suites do so for the methods they cover.
#[derive(Clone, Copy, Debug)]
enum SigningMethod {
    /// secp256k1 ECDSA with one of the node's dev keys.
    Ecdsa,
    /// ML-DSA-65 with the key seeded from one of the node's dev keys.
    MlDsa65,
}

impl SigningMethod {
    /// The dev account on the derivation path for this signing scheme.
    fn dev_key(self, index: usize) -> PrivateKeySigner {
        let path = match self {
            Self::Ecdsa => format!("m/44'/60'/0'/0/{index}"),
            Self::MlDsa65 => format!("m/44'/5124'/0'/0'/{index}'"),
        };
        MnemonicBuilder::<English>::default()
            .phrase(TEST_MNEMONIC)
            .derivation_path(path)
            .unwrap()
            .build()
            .unwrap()
    }

    fn wallet(self, index: usize) -> SeismicWallet<SeismicFoundry> {
        let key = self.dev_key(index);
        match self {
            Self::Ecdsa => SeismicWallet::from_ecdsa_signer(key),
            Self::MlDsa65 => SeismicWallet::from(PqSigner::from_seed(&key.to_bytes().0).unwrap()),
        }
    }

    /// Intrinsic gas a transaction pays for this method's signature.
    const fn signature_gas(self) -> u64 {
        match self {
            Self::Ecdsa => 0,
            Self::MlDsa65 => ML_DSA_65_SIGNATURE_GAS,
        }
    }
}

/// Instantiates the signed test bodies for one [`SigningMethod`], in two modules:
///
/// - `transparent`: no calldata encryption. Runs against any Seismic node that accepts the method's
///   signatures, including one that predates ML-KEM-768 calldata encryption.
/// - `shielded`: shielded writes and signed reads, which need a node with an ML-KEM-768 TEE key.
///   Its `test_call_ext_eip712_*` tests sign `0x4A` as EIP-712 typed data, all others as raw RLP.
macro_rules! signing_method_tests {
    ($signing:expr) => {
        mod transparent {
            signing_method_tests!(@tests $signing;
                test_send_transaction_with_empty_input,
                test_send_transaction,
                test_send_eip1559_and_eip2930_transactions,
                test_call_ext_transparent_call,
                test_precompile_rng_different_per_tx,
                test_legacy_tx_input_is_plaintext,
                test_gas_estimation,
            );
        }

        mod shielded {
            signing_method_tests!(@tests $signing;
                test_get_tee_pubkey,
                test_seismic_signed_call,
                test_send_seismic_transaction,
                test_subscribe_to_events,
                test_estimate_twin_encrypts_under_the_provider_pubkey,
                test_call_ext_shielded_read,
                test_call_ext_shielded_write_then_read,
                test_call_ext_shielded_increment,
                test_call_ext_shielded_read_write_read,
                test_call_ext_transparent_send_then_shielded_read,
                test_call_ext_security_params_expires_at,
                test_call_ext_security_params_encryption_nonce,
                test_call_ext_security_params_send,
                test_call_ext_eip712_read,
                test_call_ext_eip712_send,
                test_call_ext_eip712_write_then_eip712_read,
                test_seismic_call_with_expires_at,
                test_seismic_send_with_expires_at,
                test_call_ext_with_params_call,
                test_call_ext_with_params_send,
                test_precompile_aes_encrypt_decrypt,
                test_seismic_tx_input_is_encrypted,
                test_private_storage_enforcement,
            );
        }
    };
    (@tests $signing:expr; $($(#[$attr:meta])* $test:ident),* $(,)?) => {
        $(
            #[tokio::test]
            $(#[$attr])*
            async fn $test() {
                crate::tests::$test($signing).await
            }
        )*
    };
}

mod classic;
mod pq;

// ========================================================================
// Provider basics — TEE pubkey, send tx, deploy, seismic_call (signed & unsigned)
// ========================================================================

async fn test_get_tee_pubkey(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    let tee_pubkey = provider.get_tee_pubkey().await.unwrap();
    assert_eq!(
        tee_pubkey.as_ref(),
        seismic_crypto::pq::TxIoKeypair::well_known().unwrap().public_key()
    );
}

async fn test_send_transaction_with_empty_input(signing: SigningMethod) {
    let plaintext = Bytes::new();
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(plaintext).with_to(Address::ZERO).into();
    let res = provider.send_transaction(tx.into()).await.unwrap();
    let receipt = res.get_receipt().await.unwrap();
    assert_eq!(receipt.inner.inner.status(), true);
}

/// Check that SeismicUnsignedProvider correctly inherits alloy_provider ext traits
#[tokio::test]
async fn test_anvil_set_code() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    let address = address!("0xd8da6bf26964af9d7eed9e03e53415d37aa96045");
    provider.anvil_set_code(address, Bytes::from("0xbeef")).await.unwrap();

    let code = provider.get_code_at(address).await.unwrap();
    assert_eq!(code, Bytes::from("0xbeef"));
}

#[tokio::test]
async fn test_seismic_unsigned_call() {
    let plaintext = ContractTestContext::get_deploy_input_plaintext();
    let anvil = test_anvil().spawn();
    let from = anvil.addresses()[1];
    let unsigned_provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    // Make a regular (non-seismic) eth_call via standard Provider::call
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(plaintext)
        .with_kind(TxKind::Create)
        .with_from(from)
        .into();

    let res = unsigned_provider.call(tx.into()).await.unwrap();
    assert_eq!(res, ContractTestContext::get_code());
}

async fn test_seismic_signed_call(signing: SigningMethod) {
    let plaintext = ContractTestContext::get_deploy_input_plaintext();
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Deploy contract with a regular (non-seismic) transaction
    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(plaintext).with_kind(TxKind::Create).into();

    let pending_tx = provider.send_transaction(tx.into()).await.unwrap();
    let receipt = pending_tx.get_receipt().await.unwrap();
    let contract_address = receipt.contract_address.unwrap();

    // Now make a seismic call to the deployed contract using isOdd()
    let call_input = ContractTestContext::get_is_odd_input_plaintext();
    let tx = seismic_foundry_tx_builder()
        .with_input(call_input)
        .with_kind(TxKind::Call(contract_address))
        .into()
        .seismic();

    let res = provider.seismic_call_raw(SendableTx::Builder(tx.into())).await;
    assert!(res.is_ok(), "seismic_call failed: {:?}", res.unwrap_err());
    let res = res.unwrap();

    // Verify we got the expected result from isOdd() - number is 0 (even), so isOdd should
    // return false
    let expected = Bytes::from_static(&hex!(
        "0000000000000000000000000000000000000000000000000000000000000000"
    ));
    assert_eq!(res, expected);
}

async fn test_send_transaction(signing: SigningMethod) {
    let plaintext = ContractTestContext::get_deploy_input_plaintext();
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Test sending a regular (non-seismic) Create transaction
    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(plaintext).with_kind(TxKind::Create).into();

    let pending_tx = provider.send_transaction(tx.into()).await.unwrap();
    let receipt = pending_tx.get_receipt().await.unwrap();
    let contract_address = receipt.contract_address.unwrap();

    let code = provider.get_code_at(contract_address).await.unwrap();
    assert_eq!(code, ContractTestContext::get_code());
}

/// Requests that ask for a typed transparent transaction are sent as that type.
async fn test_send_eip1559_and_eip2930_transactions(signing: SigningMethod) {
    let anvil = Anvil::at(SANVIL_PATH).spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();
    let transfer = || -> SeismicTransactionRequest {
        seismic_foundry_tx_builder().with_to(Address::ZERO).with_value(U256::from(1)).into()
    };

    let mut eip1559 = transfer();
    eip1559.inner.transaction_type = Some(2);
    let receipt = provider.send_transaction(eip1559.into()).await.unwrap().get_receipt().await;
    let receipt = receipt.unwrap();
    assert!(receipt.status());
    assert!(matches!(receipt.inner.inner, SeismicReceiptEnvelope::Eip1559(_)));

    let mut eip2930 = transfer();
    eip2930.inner.access_list = Some(Default::default());
    let receipt = provider.send_transaction(eip2930.into()).await.unwrap().get_receipt().await;
    let receipt = receipt.unwrap();
    assert!(receipt.status());
    assert!(matches!(receipt.inner.inner, SeismicReceiptEnvelope::Eip2930(_)));
}

// ========================================================================
// Seismic transactions — send encrypted seismic tx, verify receipt type
// ========================================================================

async fn test_send_seismic_transaction(signing: SigningMethod) {
    let plaintext = ContractTestContext::get_deploy_input_plaintext();
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Deploy contract with a regular (non-seismic) transaction
    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(plaintext).with_kind(TxKind::Create).into();

    let pending_tx = provider.send_transaction(tx.into()).await.unwrap();
    let receipt = pending_tx.get_receipt().await.unwrap();
    let contract_address = receipt.contract_address.unwrap();
    let code = provider.get_code_at(contract_address).await.unwrap();
    assert_eq!(code, ContractTestContext::get_code());

    // Use new .seismic() API - fillers handle encryption automatically
    let tx_input = ContractTestContext::get_set_number_input_plaintext();
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(tx_input)
        .with_kind(TxKind::Call(contract_address))
        .into()
        .seismic();

    let pending_tx = provider.send_transaction(tx.into()).await.unwrap();
    let receipt = pending_tx.get_receipt().await.unwrap();

    assert!(receipt.status());
    match receipt.inner.inner {
        SeismicReceiptEnvelope::Seismic(_r) => {}
        _ => {
            panic!("expected seismic receipt");
        }
    }
}

// ========================================================================
// Events — WebSocket subscription for contract events
// ========================================================================

async fn test_subscribe_to_events(signing: SigningMethod) {
    let plaintext = ContractTestContext::get_deploy_input_plaintext();
    let anvil = test_anvil().block_time(2).spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();
    let ws_provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .connect_ws(anvil.ws_endpoint_url())
        .await
        .unwrap();

    // Deploy contract with a regular (non-seismic) transaction
    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(plaintext).with_kind(TxKind::Create).into();
    let pending_tx = provider.send_transaction(tx.into()).await.unwrap();
    let receipt = pending_tx.get_receipt().await.unwrap();
    let contract_address = receipt.contract_address.unwrap();
    let code = provider.get_code_at(contract_address).await.unwrap();
    assert_eq!(code, ContractTestContext::get_code());
    let filter = Filter::new().address(contract_address);

    // subscribe to events
    let event_sub = ws_provider.subscribe_logs(&filter).await.unwrap();

    // set number - use new .seismic() API
    let tx_input_set_number = ContractTestContext::get_set_number_input_plaintext();
    let tx_set_number: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(tx_input_set_number)
        .with_kind(TxKind::Call(contract_address))
        .into()
        .seismic();

    let pending_tx_set_number = provider.send_transaction(tx_set_number.into()).await.unwrap();
    let receipt_set_number = pending_tx_set_number.get_receipt().await.unwrap();

    assert!(receipt_set_number.status());

    // increment number - use new .seismic() API
    let tx_input_increment_number = ContractTestContext::get_increment_input_plaintext();
    let tx_increment_number: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(tx_input_increment_number)
        .with_kind(TxKind::Call(contract_address))
        .into()
        .seismic();

    let pending_tx_increment_number =
        provider.send_transaction(tx_increment_number.into()).await.unwrap();
    let receipt_increment_number = pending_tx_increment_number.get_receipt().await.unwrap();

    assert!(receipt_increment_number.status());

    // Check for events with timeout
    let mut event_stream = event_sub.into_stream();
    let mut num_set_events_received = 0;
    let mut num_increment_events_received = 0;
    let mut total_events_received = 0;

    for _ in 0..5 {
        tokio::select! {
            event_opt = event_stream.next() => {
                match event_opt {
                    Some(log) => {
                        if log.topic0() == Some(&ISeismicCounter::setNumberEmit::SIGNATURE_HASH) {
                            num_set_events_received += 1;
                            total_events_received += 1;
                        }
                        else if log.topic0() == Some(&ISeismicCounter::incrementEmit::SIGNATURE_HASH) {
                            num_increment_events_received += 1;
                            total_events_received += 1;
                        }
                    }
                    None => {
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(tokio::time::Duration::from_secs(5)) => {
                break;
            }
        }
    }

    assert!(
        num_set_events_received == 1,
        "Number of set events received: {}",
        num_set_events_received
    );
    assert!(
        num_increment_events_received == 1,
        "Number of increment events received: {}",
        num_increment_events_received
    );
    assert!(total_events_received == 2, "Total events received: {}", total_events_received);

    drop(anvil);
}

// ========================================================================
// SeismicCallExt tests — contract.method().seismic().call()/send()
// ========================================================================

sol! {
    #[sol(rpc)]
    contract SeismicCounter {
        function setNumber(suint256 newNumber) public;
        function increment() public;
        function isOdd() public view returns (bool);
    }
}

/// Helper: deploy the SeismicCounter test contract
/// The elements filler skips empty calldata, so the request's encryption pubkey is whatever
/// the caller set. The estimate twin encrypts under the provider's secret key, so its pubkey
/// must be the provider's or the node derives a different key and authentication fails.
async fn test_estimate_twin_encrypts_under_the_provider_pubkey(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(0);
    let sender = wallet.default_signer().unwrap().address();
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet.clone())
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // STOP bytecode, so a call with empty calldata executes instead of reverting.
    let recipient = Address::repeat_byte(0x44);
    provider.anvil_set_code(recipient, Bytes::from_static(&[0x00])).await.unwrap();
    let block_hash =
        provider.get_block_by_number(Default::default()).await.unwrap().unwrap().header.hash;

    let mut tx = SeismicTransactionRequest::default().with_signed_read();
    let elements = tx.seismic_elements.as_mut().unwrap();
    elements.recent_block_hash = block_hash;
    elements.expires_at_block = 100;
    tx.inner.from = Some(sender);
    tx.inner.to = Some(recipient.into());
    tx.inner.nonce = Some(0);
    tx.inner.chain_id = Some(31337);
    tx.inner.input = Bytes::new().into();
    tx.inner.gas_price = Some(1_000_000_000);

    let tee = seismic_crypto::pq::TxIoKeypair::well_known().unwrap();
    let elements_filler = SeismicElementsFiller::with_tee_pubkey(tee.public_key());
    let gas_filler = SeismicGasFiller::<SeismicFoundry>::new(anvil.endpoint_url(), wallet)
        .with_encryption(elements_filler.encryption().clone());

    let fillable = gas_filler.prepare(&provider, &tx.clone().into()).await.unwrap();
    let filled = gas_filler
        .fill(fillable, SendableTx::Builder(tx.into()))
        .await
        .expect("estimate twin failed to authenticate");

    let gas = match filled {
        SendableTx::Builder(builder) => builder.gas_limit(),
        SendableTx::Envelope(_) => None,
    };
    // STOP uses no execution gas. For empty plaintext the filler budgets a 16-byte
    // authentication tag at the EIP-7623 floor of 40 gas per nonzero byte.
    let expected = 21_000 + 16 * 40 + signing.signature_gas();
    assert_eq!(gas, Some(expected), "expected the encrypted call's gas floor");
}

async fn deploy_test_contract(
    anvil: &AnvilInstance,
    signing: SigningMethod,
) -> (SeismicSignedProvider<SeismicFoundry>, alloy_primitives::Address) {
    deploy_contract_at(anvil.endpoint_url(), signing.wallet(1)).await
}

async fn deploy_contract_at(
    endpoint: reqwest::Url,
    wallet: SeismicWallet<SeismicFoundry>,
) -> (SeismicSignedProvider<SeismicFoundry>, Address) {
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(endpoint)
        .await
        .unwrap();

    let plaintext = ContractTestContext::get_deploy_input_plaintext();
    let mut tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(plaintext).with_kind(TxKind::Create).into();
    tx.inner.access_list = Some(Default::default());
    tx.inner.gas_price = Some(2_000_000_000);
    tx.inner.gas = Some(2_000_000);
    let receipt = provider.send_transaction(tx.into()).await.unwrap().get_receipt().await.unwrap();
    let contract_address = receipt.contract_address.unwrap();

    (provider, contract_address)
}

async fn test_call_ext_shielded_read(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let contract = SeismicCounter::new(addr, &provider);

    // Shielded read: number is 0, isOdd returns false
    let is_odd = contract.isOdd().seismic().call().await;
    assert!(is_odd.is_ok(), "seismic().call() failed: {:?}", is_odd.unwrap_err());
    assert!(!is_odd.unwrap());
}

async fn test_call_ext_shielded_write_then_read(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let contract = SeismicCounter::new(addr, &provider);

    // Shielded write: setNumber(5)
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(5)))
        .seismic()
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Shielded read: 5 is odd
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "5 should be odd");
}

async fn test_call_ext_shielded_increment(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let contract = SeismicCounter::new(addr, &provider);

    // Shielded write: increment from 0 to 1
    let receipt = contract.increment().seismic().send().await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status());

    // Shielded read: 1 is odd
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "1 should be odd");
}

async fn test_call_ext_shielded_read_write_read(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let contract = SeismicCounter::new(addr, &provider);

    // Shielded read: number is 0, isOdd returns false
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(!is_odd, "0 should not be odd");

    // Shielded write: setNumber(7)
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(7)))
        .seismic()
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Shielded read: 7 is odd
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "7 should be odd");
}

async fn test_call_ext_transparent_call(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let contract = SeismicCounter::new(addr, &provider);

    // Transparent read (no .seismic()): standard eth_call
    let is_odd = contract.isOdd().call().await;
    assert!(is_odd.is_ok(), "transparent call() failed: {:?}", is_odd.unwrap_err());
    assert!(!is_odd.unwrap());
}

async fn test_call_ext_transparent_send_then_shielded_read(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let contract = SeismicCounter::new(addr, &provider);

    // Transparent write (no .seismic()): standard send_transaction
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(3)))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Shielded read to verify the transparent write worked
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "3 should be odd");
}

async fn test_call_ext_security_params_expires_at(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;
    let contract = SeismicCounter::new(addr, &provider);

    let current_block = provider.get_block_number().await.unwrap();

    // Shielded read with custom expires_at (generous window) — should succeed
    let is_odd = contract.isOdd().seismic().expires_at(current_block + 50).call().await;
    assert!(is_odd.is_ok(), "seismic().expires_at().call() failed: {:?}", is_odd.unwrap_err());
    assert!(!is_odd.unwrap());
}

async fn test_call_ext_security_params_encryption_nonce(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;
    let contract = SeismicCounter::new(addr, &provider);

    // Shielded read with custom encryption nonce — verifies the nonce override
    // doesn't break the encryption/decryption round-trip
    let custom_nonce = alloy_primitives::aliases::U96::from(12345u64);
    let is_odd = contract.isOdd().seismic().encryption_nonce(custom_nonce).call().await;
    assert!(
        is_odd.is_ok(),
        "seismic().encryption_nonce().call() failed: {:?}",
        is_odd.unwrap_err()
    );
    assert!(!is_odd.unwrap());
}

async fn test_call_ext_security_params_send(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;
    let contract = SeismicCounter::new(addr, &provider);

    let current_block = provider.get_block_number().await.unwrap();

    // Shielded send with custom expires_at
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(9)))
        .seismic()
        .expires_at(current_block + 50)
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Verify the write worked via shielded read
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "9 should be odd");
}

// ========================================================================
// EIP-712 tests — contract.method().seismic().eip712().call()/send()
// ========================================================================

/// The same typed-data integration bodies run on sanvil in CI or a dedicated pqc-opt devnet.
async fn eip712_fixture(
    signing: SigningMethod,
    index: usize,
) -> (Option<AnvilInstance>, SeismicSignedProvider<SeismicFoundry>, Address) {
    let (node, url) = match std::env::var("SEISMIC_TEST_RPC_URL") {
        Ok(endpoint) => (None, endpoint.parse().unwrap()),
        Err(_) => {
            let node = test_anvil().spawn();
            let url = node.endpoint_url();
            (Some(node), url)
        }
    };
    let (provider, contract) = deploy_contract_at(url, signing.wallet(index)).await;
    (node, provider, contract)
}

async fn test_call_ext_eip712_read(signing: SigningMethod) {
    let (_node, provider, addr) = eip712_fixture(signing, 5).await;
    let contract = SeismicCounter::new(addr, &provider);

    // EIP-712 signed read: number is 0, isOdd returns false
    let is_odd = contract.isOdd().seismic().eip712().call().await;
    assert!(is_odd.is_ok(), "seismic().eip712().call() failed: {:?}", is_odd.unwrap_err());
    assert!(!is_odd.unwrap());
}

async fn test_call_ext_eip712_send(signing: SigningMethod) {
    let (_node, provider, addr) = eip712_fixture(signing, 7).await;
    let contract = SeismicCounter::new(addr, &provider);

    // EIP-712 signed write: setNumber(11)
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(11)))
        .seismic()
        .eip712()
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Verify via standard shielded read: 11 is odd
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "11 should be odd");
}

async fn test_call_ext_eip712_write_then_eip712_read(signing: SigningMethod) {
    let (_node, provider, addr) = eip712_fixture(signing, 8).await;
    let contract = SeismicCounter::new(addr, &provider);

    // EIP-712 write
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(13)))
        .seismic()
        .eip712()
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // EIP-712 read
    let is_odd = contract.isOdd().seismic().eip712().call().await.unwrap();
    assert!(is_odd, "13 should be odd");
}

// ========================================================================
// seismic_call_with / seismic_send_with tests (provider-level _with variants)
// ========================================================================

async fn test_seismic_call_with_expires_at(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let current_block = provider.get_block_number().await.unwrap();

    // seismic_call_with using SecurityParams with a custom expires_at
    let is_odd = provider
        .seismic_call_with(
            addr,
            SeismicCounter::isOddCall {},
            crate::SecurityParams::default().expires_at(current_block + 10),
        )
        .await;
    assert!(is_odd.is_ok(), "seismic_call_with failed: {:?}", is_odd.unwrap_err());
    assert!(!is_odd.unwrap());
}

async fn test_seismic_send_with_expires_at(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;

    let current_block = provider.get_block_number().await.unwrap();

    // seismic_send_with using SecurityParams with a custom expires_at
    let receipt = provider
        .seismic_send_with(
            addr,
            SeismicCounter::setNumberCall {
                newNumber: alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(42)),
            },
            crate::SecurityParams::default().expires_at(current_block + 50),
        )
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Verify the write via a shielded read — 42 is even
    let contract = SeismicCounter::new(addr, &provider);
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(!is_odd, "42 should not be odd");
}

// ========================================================================
// with_params on the builder path
// ========================================================================

async fn test_call_ext_with_params_call(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;
    let contract = SeismicCounter::new(addr, &provider);

    let current_block = provider.get_block_number().await.unwrap();

    // Use with_params on the builder path for a read
    let is_odd = contract
        .isOdd()
        .seismic()
        .with_params(crate::SecurityParams::default().expires_at(current_block + 10))
        .call()
        .await;
    assert!(is_odd.is_ok(), "with_params().call() failed: {:?}", is_odd.unwrap_err());
    assert!(!is_odd.unwrap());
}

async fn test_call_ext_with_params_send(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let (provider, addr) = deploy_test_contract(&anvil, signing).await;
    let contract = SeismicCounter::new(addr, &provider);

    let current_block = provider.get_block_number().await.unwrap();

    // Use with_params on the builder path for a write
    let receipt = contract
        .setNumber(alloy_primitives::aliases::SUInt(alloy_primitives::U256::from(17)))
        .seismic()
        .with_params(crate::SecurityParams::default().expires_at(current_block + 50))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    assert!(receipt.status());

    // Verify: 17 is odd
    let is_odd = contract.isOdd().seismic().call().await.unwrap();
    assert!(is_odd, "17 should be odd");
}

// ========================================================================
// Precompile E2E (via contract) — EncryptedLogs exercising RNG + AES-GCM
// ========================================================================

/// End-to-end test of AES precompiles via the EncryptedLogs contract:
/// 1. Deploy contract
/// 2. Set AES key
/// 3. Encrypt "hello world" (uses RNG + AES-encrypt precompiles)
/// 4. Decrypt on-chain via seismic_call (uses AES-decrypt precompile)
/// 5. Cross-check with local AES decryption
async fn test_precompile_aes_encrypt_decrypt(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // 1. Deploy EncryptedLogs contract
    let contract = EncryptedLogs::deploy(&provider).await.unwrap();

    // 2. Set AES key — suint256 param, auto-encrypts
    let private_key =
        B256::from(hex!("7e34abdcd62eade2e803e0a8123a0015ce542b380537eff288d6da420bcc2d3b"));
    contract
        .setAESKey(alloy_primitives::aliases::SUInt(U256::from_be_bytes(*private_key)))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();

    // 3. Submit "hello world" — triggers RNG precompile for nonce + AES-encrypt precompile
    let message = Bytes::from("hello world");
    let receipt = contract
        .submitMessage(message.to_vec().into())
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();

    // 4. Extract EncryptedMessage event: EncryptedMessage(uint96 indexed nonce, bytes ciphertext)
    let logs = receipt.inner.inner.logs();
    assert_eq!(logs.len(), 1, "Expected exactly one EncryptedMessage event");

    let log = logs[0].log_decode::<EncryptedLogs::EncryptedMessage>().unwrap();
    let nonce = log.inner.data.nonce;
    let ciphertext = log.inner.data.ciphertext;

    // 5. On-chain decrypt via seismic signed read (uses AES-decrypt precompile)
    let output = contract.decrypt(nonce, ciphertext.clone()).seismic().call().await.unwrap();

    // 6. Cross-check: local AES decryption
    let secp_private =
        seismic_crypto::secp256k1::SecretKey::from_slice(private_key.as_ref()).unwrap();
    let aes_key: [u8; 32] = secp_private.secret_bytes()[0..32].try_into().unwrap();
    let nonce_bytes: [u8; 12] = nonce.to_be_bytes();
    let decrypted_locally = seismic_crypto::aes_decrypt(&aes_key.into(), &ciphertext, nonce_bytes)
        .expect("Local AES decryption failed");
    assert_eq!(decrypted_locally, message, "Local decryption should match original message");

    // 7. Verify on-chain result matches
    let final_string =
        String::from_utf8(output.to_vec()).expect("Invalid UTF-8 in decrypted bytes");
    assert_eq!(final_string, "hello world");
}

// ========================================================================
// Precompile regression — RNG entropy varies per transaction
// ========================================================================

/// Regression test: RNG precompile should produce different output per transaction.
/// Before a fix, tx_hash defaulted to B256::ZERO causing identical RNG seeds.
async fn test_precompile_rng_different_per_tx(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Deploy two instances of the RNG caller contract
    let deploy_code = get_rng_caller_deploy_bytecode();
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(deploy_code.clone())
        .with_kind(TxKind::Create)
        .into();
    let contract_1 = provider
        .send_transaction(tx.into())
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap();

    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(deploy_code).with_kind(TxKind::Create).into();
    let contract_2 = provider
        .send_transaction(tx.into())
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap()
        .contract_address
        .unwrap();

    // Call each contract (triggers RNG precompile, stores result in slot 0)
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(Bytes::new())
        .with_kind(TxKind::Call(contract_1))
        .into();
    let receipt = provider.send_transaction(tx.into()).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status(), "Call to contract 1 should succeed");

    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(Bytes::new())
        .with_kind(TxKind::Call(contract_2))
        .into();
    let receipt = provider.send_transaction(tx.into()).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status(), "Call to contract 2 should succeed");

    // Read stored RNG values from slot 0
    let rng_a = provider.get_storage_at(contract_1, U256::from(0)).await.unwrap();
    let rng_b = provider.get_storage_at(contract_2, U256::from(0)).await.unwrap();

    assert_ne!(rng_a, U256::ZERO, "RNG output A should not be zero");
    assert_ne!(rng_b, U256::ZERO, "RNG output B should not be zero");
    assert_ne!(
        rng_a, rng_b,
        "RNG precompile should produce different output for different transactions"
    );
}

// ========================================================================
// Calldata privacy — seismic tx input encrypted, legacy tx visible
// ========================================================================

/// Seismic transaction input should be encrypted when retrieved via getTransaction.
/// The plaintext calldata should NOT appear in the stored transaction.
async fn test_seismic_tx_input_is_encrypted(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Send a seismic transaction with known plaintext calldata to address(0)
    let plaintext_data = Bytes::from_static(&hex!("deadbeef"));
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(plaintext_data.clone())
        .with_kind(TxKind::Call(Address::ZERO))
        .with_value(alloy_primitives::U256::from(1))
        .into()
        .seismic();
    let receipt = provider.send_transaction(tx.into()).await.unwrap().get_receipt().await.unwrap();
    let tx_hash = receipt.transaction_hash;

    // Retrieve the transaction and check its input field
    let tx: serde_json::Value =
        provider.raw_request("eth_getTransactionByHash".into(), (tx_hash,)).await.unwrap();
    let input = tx["input"].as_str().unwrap_or("");

    // The plaintext "deadbeef" should NOT appear in the stored input
    assert!(
        !input.contains("deadbeef"),
        "Seismic tx input should be encrypted, not contain plaintext. Got: {}",
        input
    );
}

/// Legacy (non-seismic) transaction input should be visible as plaintext.
async fn test_legacy_tx_input_is_plaintext(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Send a NON-seismic transaction with known calldata
    let plaintext_data = Bytes::from_static(&hex!("1234567890abcdef"));
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(plaintext_data)
        .with_kind(TxKind::Call(Address::ZERO))
        .with_value(alloy_primitives::U256::from(1))
        .into();
    let receipt = provider.send_transaction(tx.into()).await.unwrap().get_receipt().await.unwrap();
    let tx_hash = receipt.transaction_hash;

    // Retrieve the transaction and check its input field
    let tx: serde_json::Value =
        provider.raw_request("eth_getTransactionByHash".into(), (tx_hash,)).await.unwrap();
    let input = tx["input"].as_str().unwrap_or("");

    // The plaintext should appear as-is
    assert!(
        input.contains("1234567890abcdef"),
        "Legacy tx input SHOULD contain plaintext. Got: {}",
        input
    );
}

// ========================================================================
// Gas estimation — estimate_gas for contract calls
// ========================================================================

/// Gas estimation should work for calls to contracts with shielded storage.
async fn test_gas_estimation(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Deploy contract
    let deploy_input = ContractTestContext::get_deploy_input_plaintext();
    let tx: SeismicTransactionRequest =
        seismic_foundry_tx_builder().with_input(deploy_input).with_kind(TxKind::Create).into();
    let receipt = provider.send_transaction(tx.into()).await.unwrap().get_receipt().await.unwrap();
    let contract_addr = receipt.contract_address.unwrap();

    // Estimate gas for a regular call to the contract
    let call_input = ContractTestContext::get_set_number_input_plaintext();
    let tx: SeismicTransactionRequest = seismic_foundry_tx_builder()
        .with_input(call_input)
        .with_kind(TxKind::Call(contract_addr))
        .into();

    let gas = provider.estimate_gas(tx.into()).await.unwrap();
    assert!(gas > 0, "Gas estimate should be non-zero");
    assert!(gas < 1_000_000, "Gas estimate should be reasonable (< 1M)");
}

// ========================================================================
// Direct precompile calls — call Mercury precompiles (0x64-0x69) via eth_call
// ========================================================================

/// ECDH precompile: derives shared secret from secret key + public key.
#[tokio::test]
async fn test_precompile_ecdh() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    // Use test keys
    let sk = hex!("7e38022030c40773cc561c1cc9c0053e48b0be2cee33c13495f096942ea176ef");
    let pk_secret =
        seismic_crypto::secp256k1::SecretKey::from_slice(&sk).expect("valid secret key");
    let pk_public = pk_secret.public_key(&seismic_crypto::secp256k1::Secp256k1::new());
    let pk_bytes = pk_public.serialize(); // 33 bytes compressed

    let sk_fixed = FixedBytes::<32>::from(sk);
    let result = precompiles::call::ecdh::<SeismicFoundry, _>(&provider, &sk_fixed, &pk_bytes)
        .await
        .unwrap();
    assert_ne!(result, FixedBytes::<32>::ZERO, "ECDH result should not be all zeros");

    // Cross-check: compute ECDH + HKDF locally and verify it matches
    let shared_secret = seismic_crypto::secp256k1::ecdh::SharedSecret::new(&pk_public, &pk_secret);
    let local_aes_key = seismic_crypto::derive_aes_key(
        &shared_secret,
        seismic_crypto::AesKeyDomain::EcdhPrecompile,
    )
    .expect("HKDF derivation failed");
    assert_eq!(
        result.as_slice(),
        local_aes_key.as_slice(),
        "ECDH precompile should match local derivation"
    );
}

/// HKDF precompile: derives key from input key material.
#[tokio::test]
async fn test_precompile_hkdf_string() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    let input = Bytes::from("HelloHKDF");
    let result =
        precompiles::call::hkdf::<SeismicFoundry, _>(&provider, input.as_ref()).await.unwrap();

    // Known test vector from TS tests
    let expected = hex!("7f527a655fecfa58cd49e00b13684f2df335a3e1a3b9bee749f4d494087038f2");
    assert_eq!(result.as_slice(), expected, "HKDF output should match known test vector");
}

/// HKDF precompile with hex input.
#[tokio::test]
async fn test_precompile_hkdf_hex() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    let input = hex!("1234abcd");
    let result = precompiles::call::hkdf::<SeismicFoundry, _>(&provider, &input).await.unwrap();

    let expected = hex!("67b4c8f882a3a82e4eb12b97aa70652afd62167d0ffd28f81b22e1684c1e8fb2");
    assert_eq!(result.as_slice(), expected, "HKDF hex output should match known test vector");
}

/// secp256k1 precompile: signs a message hash with a secret key.
#[tokio::test]
async fn test_precompile_secp256k1_sign() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    // Use a known secret key
    let sk_bytes = hex!("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    let msg_hash = keccak256("test message for secp256k1 precompile");

    let sk_fixed = FixedBytes::<32>::from(sk_bytes);
    let msg_fixed = FixedBytes::<32>::from(*msg_hash);
    let sig =
        precompiles::call::secp256k1_sign::<SeismicFoundry, _>(&provider, &sk_fixed, &msg_fixed)
            .await
            .unwrap();

    // Verify: the signature should be non-zero
    assert_ne!(
        sig.signature,
        FixedBytes::<64>::ZERO,
        "secp256k1 signature should not be all zeros"
    );

    // Verify the recovery id is valid (0 or 1)
    assert!(sig.recovery_id <= 1, "Recovery id should be 0 or 1, got {}", sig.recovery_id);

    // Cross-check: recover the signer's public key using ecrecover.
    // The precompile signs the raw 32-byte digest (no extra hashing).
    let sk = seismic_crypto::secp256k1::SecretKey::from_slice(&sk_bytes).expect("valid secret key");
    let expected_pk = sk.public_key(&seismic_crypto::secp256k1::Secp256k1::new()).serialize();

    let recoverable_sig = seismic_crypto::secp256k1::ecdsa::RecoverableSignature::from_compact(
        sig.signature.as_slice(),
        seismic_crypto::secp256k1::ecdsa::RecoveryId::try_from(sig.recovery_id as i32).unwrap(),
    )
    .expect("valid recoverable signature");
    let msg = seismic_crypto::secp256k1::Message::from_digest(*msg_hash);
    let recovered = seismic_crypto::secp256k1::Secp256k1::new()
        .recover_ecdsa(&msg, &recoverable_sig)
        .expect("recovery should succeed");
    assert_eq!(recovered.serialize(), expected_pk, "Recovered public key should match signer");
}

/// RNG precompile: direct call returns random bytes.
#[tokio::test]
async fn test_precompile_rng_direct() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    let result = precompiles::call::rng::<SeismicFoundry, _>(&provider, 32, &[]).await.unwrap();
    assert_eq!(result.len(), 32, "RNG should return 32 bytes");
    assert_ne!(result, Bytes::from(vec![0u8; 32]), "RNG output should not be all zeros");
}

/// RNG precompile with personalization data.
#[tokio::test]
async fn test_precompile_rng_with_personalization() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    let result = precompiles::call::rng::<SeismicFoundry, _>(&provider, 32, b"test").await.unwrap();
    assert_eq!(result.len(), 32, "RNG with pers should return 32 bytes");
    assert_ne!(result, Bytes::from(vec![0u8; 32]), "RNG with pers should not be all zeros");
}

/// AES-GCM encrypt then decrypt roundtrip via precompiles.
#[tokio::test]
async fn test_precompile_aes_gcm_roundtrip() {
    let anvil = test_anvil().spawn();
    let provider =
        crate::SeismicProviderBuilder::new().foundry().connect_http(anvil.endpoint_url());

    let key = FixedBytes::<32>::ZERO;
    let nonce = FixedBytes::<12>::ZERO;
    let plaintext = b"HelloAESGCM";

    let ciphertext =
        precompiles::call::aes_encrypt::<SeismicFoundry, _>(&provider, &key, &nonce, plaintext)
            .await
            .unwrap();
    assert!(!ciphertext.is_empty(), "Ciphertext should not be empty");
    assert_ne!(ciphertext.as_ref(), plaintext, "Ciphertext should differ from plaintext");

    let decrypted =
        precompiles::call::aes_decrypt::<SeismicFoundry, _>(&provider, &key, &nonce, &ciphertext)
            .await
            .unwrap();
    assert_eq!(decrypted.as_ref(), plaintext, "Decrypted should match original plaintext");
}

// ========================================================================
// Private storage enforcement — SLOAD blocked, CLOAD via seismic_call works
// ========================================================================

/// Deploy a contract with both public and private storage, then verify
/// that SLOAD on a private slot is rejected while CLOAD works.
async fn test_private_storage_enforcement(signing: SigningMethod) {
    let anvil = test_anvil().spawn();
    let wallet = signing.wallet(1);
    let provider = crate::SeismicProviderBuilder::new()
        .foundry()
        .wallet(wallet)
        .connect_http(anvil.endpoint_url())
        .await
        .unwrap();

    // Deploy FlaggedStorageTest contract
    let contract = FlaggedStorageTest::deploy(&provider).await.unwrap();

    // Set public storage: setPublic(42)
    contract.setPublic(U256::from(42)).send().await.unwrap().get_receipt().await.unwrap();

    // Set private storage: setPrivate(99) — suint256 param, auto-encrypts
    contract
        .setPrivate(alloy_primitives::aliases::SUInt(U256::from(99)))
        .send()
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();

    // readPublicSload() — should succeed and return 42
    let value = contract.readPublicSload().call().await.unwrap();
    assert_eq!(value, U256::from(42), "readPublicSload should return 42");

    // readPrivateSloadRaw() — raw SLOAD on private slot should be blocked.
    let result = contract.readPrivateSloadRaw().call().await;
    match result {
        Err(_) => {} // error is expected behavior
        Ok(data) => {
            assert_eq!(
                data,
                U256::ZERO,
                "Raw SLOAD on private storage should return 0, not the actual value (99)"
            );
        }
    }

    // readPrivateCload() — CLOAD via seismic signed read, should SUCCEED
    let value = contract.readPrivateCload().seismic().call().await.unwrap();
    assert_eq!(value, U256::from(99), "readPrivateCload should return 99");
}

/// Entry-point regression for authenticated estimates and empty signed reads. Run against a fresh
/// PQ dev node with its test mnemonic allocation.
#[tokio::test]
#[ignore = "requires a local PQ reth dev node"]
async fn pq_reth_authenticated_estimate_and_empty_read() {
    let endpoint = std::env::var("SEISMIC_TEST_RPC_URL").unwrap();
    let signer = PqSigner::from_seed(&SigningMethod::MlDsa65.dev_key(9).to_bytes().0).unwrap();
    let sender = signer.address();
    let url: reqwest::Url = endpoint.parse().unwrap();
    let builder = crate::SeismicProviderBuilder::new().wallet(SeismicWallet::new(signer));
    let provider = match url.scheme() {
        "ws" | "wss" => builder.connect_ws(url).await,
        _ => builder.connect_http(url).await,
    }
    .unwrap();

    // The constructor requires nonzero value. Its runtime returns CALLER for empty calldata.
    let mut deploy = SeismicTransactionRequest::default();
    deploy.inner.to = Some(TxKind::Create);
    deploy.inner.value = Some(U256::from(1));
    // A partially priced EIP-1559 request must retain its fee cap while filling the tip.
    deploy.inner.max_fee_per_gas = Some(2_000_000_000);
    deploy.inner.input =
        Bytes::from_static(&hex!("3415601157600760155f3960075ff300005b5f5ffd335f5260205ff3"))
            .into();
    let receipt = provider.send_transaction(deploy).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status());
    let contract = receipt.contract_address.unwrap();
    let call = SeismicTransactionRequest::default().to(contract).with_signed_read();
    let response = provider.seismic_call_raw(SendableTx::Builder(call)).await.unwrap();
    assert_eq!(response.as_ref(), sender.into_word().as_slice());

    // Seismic carries EIP-2930 lists on the wire and ignores them for charging and warming.
    let mut transfer = SeismicTransactionRequest::default().to(sender);
    transfer.inner.gas_price = Some(2_000_000_000);
    transfer.inner.access_list =
        Some(alloy_rpc_types_eth::AccessList(vec![alloy_rpc_types_eth::AccessListItem {
            address: sender,
            storage_keys: vec![B256::ZERO],
        }]));
    let receipt = provider.send_transaction(transfer).await.unwrap().get_receipt().await.unwrap();
    assert!(receipt.status());
    assert_eq!(receipt.gas_used, 21_000 + ML_DSA_65_SIGNATURE_GAS);
}
