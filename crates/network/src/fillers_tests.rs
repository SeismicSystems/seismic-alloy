use super::*;
use crate::{
    foundry::SeismicFoundry,
    wallet::{EcdsaSigner, PqSigner},
    SeismicReth,
};
use alloy_primitives::{Address, B256, U256};
use alloy_signer_local::PrivateKeySigner;
use alloy_transport::mock::Asserter;
use seismic_alloy_consensus::{WireGas, ML_DSA_65_SIGNATURE_GAS};
use seismic_crypto::pq::TxIoKeypair;

/// The TEE key of a node that predates ML-KEM-768 calldata encryption: a compressed
/// secp256k1 point.
const SECP256K1_TEE_PUBKEY: [u8; 33] = [0x02; 33];

/// The gas the mocked node answers `eth_estimateGas` with.
const NODE_ESTIMATE: u64 = 54_321;

/// Has an ECDSA wallet's gas filler choose the gas limit of `request`. Returns the outcome
/// and whether the node was asked for an estimate.
fn estimated(
    encryption: CalldataEncryption,
    mut request: SeismicTransactionRequest,
    fees: GasFillable,
) -> (TransportResult<SeismicTransactionRequest>, bool) {
    let pk: PrivateKeySigner =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
    request.inner.from = Some(pk.address());
    request.inner.nonce = Some(0);
    request.inner.chain_id = Some(31337);
    let filler = SeismicGasFiller::<SeismicReth>::new(
        "http://localhost:8545".parse().unwrap(),
        SeismicWallet::new(EcdsaSigner::new(pk)),
    )
    .with_encryption(encryption);

    let node = Asserter::new();
    node.push_success(&U256::from(NODE_ESTIMATE));
    let pending = SignedEstimate {
        block_hash: B256::repeat_byte(0x11),
        block_number: 1,
        base_fee: 1,
        client: RpcClient::mocked(node.clone()).into_inner(),
        plaintext: request.inner.input.input().cloned().unwrap_or_default(),
    };
    let filled = futures::executor::block_on(
        filler.fill((fees, Some(pending)), SendableTx::Builder(request)),
    )
    .map(|filled| match filled {
        SendableTx::Builder(request) => request,
        SendableTx::Envelope(_) => panic!("expected a builder"),
    });
    let asked = node.read_q().is_empty();
    (filled, asked)
}

fn tx_type(request: &SeismicTransactionRequest) -> u8 {
    TransactionBuilder::<SeismicReth>::output_tx_type(request).into()
}

#[tokio::test]
async fn estimates_use_the_plaintext_of_an_already_sealed_request() {
    let signer = PrivateKeySigner::random();
    let sender = signer.address();
    let encryption =
        CalldataEncryption::for_tee_pubkey(TxIoKeypair::well_known().unwrap().public_key());
    let (key, secret) = encryption.keys().unwrap();
    let mut request =
        SeismicTransactionRequest::default().to(sender).from(sender).nonce(0).seismic();
    request.inner.chain_id = Some(31337);
    request.inner.gas_price = Some(1);
    request.set_seismic_elements(TxSeismicElements::default().with_encapsulated_key(key.clone()));
    let expected = Bytes::from_static(b"contract input");
    request.inner.input =
        request.metadata(sender).unwrap().client_encrypt(&expected, secret).unwrap().into();
    let filler =
        SeismicGasFiller::<SeismicReth>::from_wallet(SeismicWallet::from_ecdsa_signer(signer))
            .with_encryption(encryption);
    let node = Asserter::new();
    node.push_success(&<SeismicReth as Network>::BlockResponse::default());
    let provider = alloy_provider::RootProvider::new(RpcClient::mocked(node));
    let (_, pending) = filler.prepare(&provider, &request).await.unwrap();
    assert_eq!(pending.unwrap().plaintext, expected);
}

#[tokio::test]
async fn blob_and_delegation_requests_fill_dynamic_fees_without_fee_hints() {
    for ty in [3, 4] {
        let filler = SeismicGasFiller::<SeismicReth>::from_wallet(
            SeismicWallet::from_ecdsa_signer(PrivateKeySigner::random()),
        );
        let request = SeismicTransactionRequest::default()
            .to(Address::ZERO)
            .transaction_type(ty)
            .gas_limit(500_000);
        let node = Asserter::new();
        node.push_success(&alloy_rpc_types_eth::FeeHistory {
            base_fee_per_gas: vec![1, 1],
            ..Default::default()
        });
        let provider = alloy_provider::RootProvider::new(RpcClient::mocked(node));
        let (fees, _) = filler.prepare(&provider, &request).await.unwrap();
        assert!(matches!(fees, GasFillable::Eip1559 { .. }));
    }
}

/// A node that predates ML-KEM-768 calldata encryption cannot open an estimate twin. A
/// transparent write is then estimated as the transaction it is, of the type it asks for.
#[test]
fn transparent_write_is_estimated_as_itself_without_calldata_encryption() {
    let unavailable = || CalldataEncryption::for_tee_pubkey(&SECP256K1_TEE_PUBKEY);
    let transfer = || SeismicTransactionRequest::default().to(Address::ZERO);

    let fees = GasFillable::Legacy { gas_limit: 30_000_000, gas_price: 1 };
    let (filled, asked) = estimated(unavailable(), transfer(), fees);
    let filled = filled.unwrap();
    assert!(asked);
    assert_eq!(filled.inner.gas, Some(NODE_ESTIMATE));
    assert!(filled.seismic_elements.is_none());
    assert_eq!(tx_type(&filled), 0);

    let mut eip1559 = transfer();
    eip1559.inner.transaction_type = Some(2);
    let fees = GasFillable::Eip1559 {
        gas_limit: 30_000_000,
        estimate: Eip1559Estimation { max_fee_per_gas: 2, max_priority_fee_per_gas: 1 },
    };
    let (filled, asked) = estimated(unavailable(), eip1559, fees);
    let filled = filled.unwrap();
    assert!(asked);
    assert_eq!(filled.inner.gas, Some(NODE_ESTIMATE));
    assert!(filled.seismic_elements.is_none());
    assert_eq!(tx_type(&filled), 2);
}

/// A shielded write has no estimate without calldata encryption, and nothing is sent.
#[test]
fn shielded_write_is_not_estimated_without_calldata_encryption() {
    let fees = GasFillable::Legacy { gas_limit: 30_000_000, gas_price: 1 };
    let (filled, asked) = estimated(
        CalldataEncryption::for_tee_pubkey(&SECP256K1_TEE_PUBKEY),
        SeismicTransactionRequest::default().to(Address::ZERO).seismic(),
        fees,
    );

    assert!(!asked);
    let err = filled.unwrap_err().to_string();
    let expected = format!(
        "node is not ML-KEM-768 enabled (got {}-byte TEE key, expected {})",
        SECP256K1_TEE_PUBKEY.len(),
        TxKem::ENCAPSULATION_KEY_LEN
    );
    assert!(err.contains(&expected), "unexpected error: {err}");
}

/// With calldata encryption, a transparent write is still estimated through its twin.
#[test]
fn transparent_write_is_estimated_through_a_twin_with_calldata_encryption() {
    let fees = GasFillable::Legacy { gas_limit: 30_000_000, gas_price: 1 };
    let (filled, asked) = estimated(
        CalldataEncryption::for_tee_pubkey(TxIoKeypair::well_known().unwrap().public_key()),
        SeismicTransactionRequest::default().to(Address::ZERO),
        fees,
    );

    let filled = filled.unwrap();
    assert!(asked);
    assert_eq!(filled.inner.gas, Some(NODE_ESTIMATE));
    assert!(filled.seismic_elements.is_none());
    assert_eq!(tx_type(&filled), 0);
}

/// Runs a plain request through the gas filler and returns the type it builds as.
fn filled_tx_type<N: SeismicNetwork>(
    wallet: SeismicWallet<N>,
    request: SeismicTransactionRequest,
    fees: GasFillable,
) -> u8
where
    N::TransactionRequest: AsRef<SeismicTransactionRequest>
        + AsMut<SeismicTransactionRequest>
        + From<SeismicTransactionRequest>
        + InputDecryptionElements,
    N::UnsignedTx: Send + Sync,
{
    let filler = SeismicGasFiller::<N>::new("http://localhost:8545".parse().unwrap(), wallet);
    let request: N::TransactionRequest = request.into();
    let filled =
        futures::executor::block_on(filler.fill((fees, None), SendableTx::Builder(request)))
            .unwrap();
    let SendableTx::Builder(request) = filled else { panic!("expected a builder") };
    assert!(filler.status(&request).is_finished());
    request.output_tx_type().into()
}

#[test]
fn pq_plain_requests_promote_legacy_to_eip2930() {
    let request = || {
        let mut request = SeismicTransactionRequest::default().to(Address::ZERO);
        request.inner.nonce = Some(0);
        request.inner.chain_id = Some(31337);
        request
    };
    let legacy_fees = || GasFillable::Legacy { gas_limit: 100_000, gas_price: 1 };

    // Priced by the filler with a PQ wallet -> promoted to EIP-2930 (type 1).
    assert_eq!(
        filled_tx_type::<SeismicReth>(
            SeismicWallet::new(PqSigner::from_seed(&[1; 32]).unwrap()),
            request(),
            legacy_fees(),
        ),
        1
    );
    assert_eq!(
        filled_tx_type::<SeismicFoundry>(
            SeismicWallet::new(PqSigner::from_seed(&[1; 32]).unwrap()),
            request(),
            legacy_fees(),
        ),
        1
    );

    // Fully priced by the caller as a legacy transaction with a PQ wallet -> promoted to 2930.
    let mut priced = request();
    priced.inner.gas_price = Some(1);
    priced.inner.gas = Some(100_000);
    assert_eq!(
        filled_tx_type::<SeismicReth>(
            SeismicWallet::new(PqSigner::from_seed(&[1; 32]).unwrap()),
            priced,
            legacy_fees(),
        ),
        1
    );
}

#[test]
fn ecdsa_plain_requests_remain_legacy() {
    let pk: PrivateKeySigner =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
    let mut request = SeismicTransactionRequest::default().to(Address::ZERO);
    request.inner.nonce = Some(0);
    request.inner.chain_id = Some(31337);
    let legacy_fees = GasFillable::Legacy { gas_limit: 100_000, gas_price: 1 };

    assert_eq!(
        filled_tx_type::<SeismicReth>(
            SeismicWallet::new(EcdsaSigner::new(pk.clone())),
            request.clone(),
            legacy_fees.clone(),
        ),
        0
    );
    assert_eq!(
        filled_tx_type::<SeismicFoundry>(
            SeismicWallet::new(EcdsaSigner::new(pk)),
            request,
            legacy_fees,
        ),
        0
    );
}

/// Twin and actual ciphertexts have the same length but not the same bytes. Whatever the
/// zero / non-zero split of either, a limit derived from the twin's estimate must cover the
/// actual transaction.
#[test]
fn twin_estimate_limit_covers_actual_wire_gas_for_any_byte_composition() {
    const LEN: usize = 1_000;
    let compositions: [Vec<u8>; 3] = [
        vec![0x00; LEN],
        vec![0xff; LEN],
        (0..LEN).map(|i| if i % 2 == 0 { 0x00 } else { 0xff }).collect(),
    ];
    for signature_gas in [0, ML_DSA_65_SIGNATURE_GAS] {
        for is_create in [false, true] {
            for twin_input in &compositions {
                for actual_input in &compositions {
                    let twin = WireGas::new(twin_input, is_create, signature_gas);
                    let actual = WireGas::new(actual_input, is_create, signature_gas);

                    // An estimate that is exactly what the twin's own bytes require.
                    let limit = gas_limit_from_twin_estimate(twin.pool_minimum(), twin, actual);
                    assert!(limit >= actual.pool_minimum());
                    assert!(limit >= twin.pool_minimum(), "the estimate is never lowered");

                    // An estimate that also pays for execution: the actual transaction
                    // must be left the same execution gas on top of its own intrinsic gas.
                    for execution in [1, 30_000, 5_000_000] {
                        let limit =
                            gas_limit_from_twin_estimate(twin.intrinsic + execution, twin, actual);
                        assert!(limit >= actual.intrinsic + execution);
                        assert!(limit >= actual.pool_minimum());
                    }

                    // The fallback for an actual ciphertext that is not known yet.
                    let bound = WireGas::upper_bound(LEN, is_create, signature_gas);
                    assert!(
                        gas_limit_from_twin_estimate(twin.pool_minimum(), twin, bound) >= limit
                    );
                }
            }
        }
    }

    // The two extremes, spelled out: a twin of zero bytes against an actual with none...
    let zeros = WireGas::new(&[0x00; LEN], false, 0);
    let non_zeros = WireGas::new(&[0xff; LEN], false, 0);
    assert_eq!(
        gas_limit_from_twin_estimate(zeros.pool_minimum(), zeros, non_zeros),
        non_zeros.pool_minimum()
    );
    // ...and the reverse, where the estimate already exceeds what the actual bytes need.
    assert_eq!(
        gas_limit_from_twin_estimate(non_zeros.pool_minimum(), non_zeros, zeros),
        non_zeros.pool_minimum()
    );
}

/// The node's estimate already meters the signed input, so nothing is added on top of it
/// when the actual bytes cost what the twin's did.
#[test]
fn twin_estimate_limit_does_not_double_count_wire_gas() {
    let twin_input: Vec<u8> = (0..1_000u32).map(|i| (i % 7) as u8).collect();
    let mut actual_input = twin_input.clone();
    actual_input.reverse();
    for signature_gas in [0, ML_DSA_65_SIGNATURE_GAS] {
        let twin = WireGas::new(&twin_input, false, signature_gas);
        let actual = WireGas::new(&actual_input, false, signature_gas);
        assert_eq!(twin, actual);

        let estimate = twin.pool_minimum() + 250_000;
        assert_eq!(gas_limit_from_twin_estimate(estimate, twin, actual), estimate);
    }

    // Only the difference in intrinsic gas is added when the bytes do differ: 10 bytes
    // turning from zero to non-zero cost 10 * (16 - 4).
    let twin = WireGas::new(&[0x00; 100], false, 0);
    let mut actual_input = [0x00; 100];
    actual_input[..10].fill(0xff);
    let actual = WireGas::new(&actual_input, false, 0);
    assert_eq!(gas_limit_from_twin_estimate(1_000_000, twin, actual), 1_000_000 + 120);
}

/// When the estimate is below what the pool requires, the limit is the pool minimum of the
/// scheme that signs: ML-DSA-65 costs exactly its signature gas more than ECDSA.
#[test]
fn twin_estimate_limit_pool_minimum_includes_the_signature_gas() {
    let input = [0xab; 200];
    let ecdsa = WireGas::new(&input, false, 0);
    let pq = WireGas::new(&input, false, ML_DSA_65_SIGNATURE_GAS);

    let ecdsa_limit = gas_limit_from_twin_estimate(0, ecdsa, ecdsa);
    let pq_limit = gas_limit_from_twin_estimate(0, pq, pq);
    assert_eq!(ecdsa_limit, ecdsa.pool_minimum());
    assert_eq!(pq_limit, pq.pool_minimum());
    assert_eq!(pq_limit - ecdsa_limit, ML_DSA_65_SIGNATURE_GAS);
}
