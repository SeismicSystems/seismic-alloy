use super::*;
use crate::SignedProviderExt;
use alloy_primitives::{Address, Bytes, B256};
use alloy_provider::{Provider, SendableTx};
use alloy_signer_local::PrivateKeySigner;
use alloy_transport::TransportError;
use seismic_alloy_consensus::TxSeismicElements;
use seismic_crypto::pq::{Kem, TxIoKeypair, TxKem};

/// Nothing listens here: a test that reaches for the node fails on the transport error.
const NO_NODE: &str = "http://127.0.0.1:1";

/// The TEE key of a node that predates ML-KEM-768 calldata encryption: a compressed
/// secp256k1 point.
const SECP256K1_TEE_PUBKEY: [u8; 33] = [0x02; 33];

const PLAINTEXT: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

fn wallet() -> SeismicWallet<SeismicReth> {
    SeismicWallet::from_ecdsa_signer(PrivateKeySigner::random())
}

fn signed_provider(tee_pubkey: &[u8]) -> SeismicSignedProvider<SeismicReth> {
    SeismicProviderBuilder::new()
        .wallet(wallet())
        .connect_http_with_tee_pubkey(NO_NODE.parse().unwrap(), tee_pubkey)
}

/// The signed provider without its decryption layer, to fill a request without sending it.
fn fill_provider(
    tee_pubkey: &[u8],
) -> FillProvider<SignedFillers<SeismicReth>, RootProvider<SeismicReth>, SeismicReth> {
    let url: reqwest::Url = NO_NODE.parse().unwrap();
    let (fillers, _) =
        SeismicProviderBuilder::new().wallet(wallet()).signed_filler_chain(url.clone(), tee_pubkey);
    ProviderBuilder::<_, _, SeismicReth>::default()
        .network::<SeismicReth>()
        .layer(fillers)
        .connect_client(RpcClient::new_http(url))
}

/// A request that needs nothing from the node to be filled and signed.
fn transparent_request() -> SeismicTransactionRequest {
    let mut request = SeismicTransactionRequest::default().to(Address::repeat_byte(0x44));
    request.inner.nonce = Some(0);
    request.inner.chain_id = Some(31337);
    request.inner.gas = Some(100_000);
    request.inner.gas_price = Some(1);
    request.inner.input = Bytes::from_static(&PLAINTEXT).into();
    request
}

fn shielded_request() -> SeismicTransactionRequest {
    let mut request = transparent_request().seismic();
    request.seismic_elements = Some(
        TxSeismicElements::default()
            .with_recent_block_hash(B256::repeat_byte(0x11))
            .with_expires_at_block(100),
    );
    request
}

fn assert_not_ml_kem_enabled(err: TransportError) {
    let expected = format!(
        "node is not ML-KEM-768 enabled (got {}-byte TEE key, expected {})",
        SECP256K1_TEE_PUBKEY.len(),
        TxKem::ENCAPSULATION_KEY_LEN
    );
    assert!(err.to_string().contains(&expected), "unexpected error: {err}");
}

#[test]
fn only_an_ml_kem_tee_pubkey_makes_calldata_encryption_available() {
    assert!(CalldataEncryption::for_tee_pubkey(TxIoKeypair::well_known().unwrap().public_key())
        .is_available());

    let secp256k1 = CalldataEncryption::for_tee_pubkey(&SECP256K1_TEE_PUBKEY);
    assert!(!secp256k1.is_available());
    assert_not_ml_kem_enabled(secp256k1.keys().unwrap_err());

    // A key of the right length that is not a valid encapsulation key is reported as such.
    let invalid = CalldataEncryption::for_tee_pubkey(&vec![0xff; TxKem::ENCAPSULATION_KEY_LEN]);
    let err = invalid.keys().unwrap_err().to_string();
    assert!(err.contains("not a valid ML-KEM-768 encapsulation key"), "unexpected error: {err}");
}

#[tokio::test]
async fn transparent_request_fills_untouched_without_an_ml_kem_tee_pubkey() {
    let filled = fill_provider(&SECP256K1_TEE_PUBKEY).fill(transparent_request()).await;

    let SendableTx::Envelope(envelope) = filled.unwrap() else { panic!("expected a signed tx") };
    assert!(SeismicReth::extract_seismic_metadata(&envelope).is_none());
    assert_eq!(SeismicReth::get_envelope_input(&envelope).as_ref(), PLAINTEXT);
}

#[tokio::test]
async fn shielded_requests_fail_without_an_ml_kem_tee_pubkey() {
    // Building the provider succeeds; using it for anything shielded does not.
    let provider = signed_provider(&SECP256K1_TEE_PUBKEY);

    let write = provider.send_transaction(shielded_request()).await;
    assert_not_ml_kem_enabled(write.unwrap_err());

    let read = SendableTx::Builder(shielded_request().with_signed_read());
    assert_not_ml_kem_enabled(provider.seismic_call_raw(read).await.unwrap_err());

    let filled = fill_provider(&SECP256K1_TEE_PUBKEY).fill(shielded_request()).await;
    assert_not_ml_kem_enabled(filled.unwrap_err());
}

#[tokio::test]
async fn shielded_request_is_encrypted_with_an_ml_kem_tee_pubkey() {
    let tee = TxIoKeypair::well_known().unwrap();
    let provider = fill_provider(tee.public_key());
    let SendableTx::Envelope(envelope) = provider.fill(shielded_request()).await.unwrap() else {
        panic!("expected a signed envelope")
    };
    let metadata = SeismicReth::extract_seismic_metadata(&envelope).unwrap();
    let input = SeismicReth::get_envelope_input(&envelope);
    assert_ne!(input.as_ref(), PLAINTEXT);
    let plaintext = metadata.decrypt_request(tee.secret_key(), input).unwrap();
    assert_eq!(plaintext, PLAINTEXT);
}

#[tokio::test]
async fn a_previous_encapsulation_does_not_mark_new_plaintext_as_encrypted() {
    let tee = TxIoKeypair::well_known().unwrap();
    let provider = fill_provider(tee.public_key());
    let SendableTx::Envelope(envelope) = provider.fill(shielded_request()).await.unwrap() else {
        panic!("expected a signed envelope")
    };
    let mut request = shielded_request();
    request.seismic_elements =
        Some(SeismicReth::extract_seismic_metadata(&envelope).unwrap().seismic_elements);
    assert!(provider
        .fill(request)
        .await
        .unwrap_err()
        .to_string()
        .contains("input does not authenticate"));
}
