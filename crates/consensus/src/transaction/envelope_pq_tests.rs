use super::*;
use crate::{address_from_public_key, PqSignature};
use alloy_consensus::transaction::SignerRecoverable;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{keccak256, Address, Signature, U256};
use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme, TxSigningKey};

fn pq_signing_key() -> TxSigningKey {
    TxSignatureScheme::signing_key_from_seed(&[7u8; 32]).unwrap()
}

fn pq_address() -> Address {
    address_from_public_key(&TxSignatureScheme::public_key(&pq_signing_key()))
}

fn pq_sign(tx: &impl SignableTransaction<SeismicSignature>) -> SeismicSignature {
    SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &tx.signature_hash()).unwrap()
}

fn sample_seismic() -> TxSeismic {
    TxSeismic { chain_id: 5124, nonce: 1, gas_price: 10, gas_limit: 120_000, ..Default::default() }
}

fn sample_seismic_with_auth_list() -> TxSeismic {
    let auth =
        Authorization { chain_id: U256::from(5124), address: Address::repeat_byte(0x11), nonce: 0 };
    let mut tx = sample_seismic();
    tx.authorization_list.push(SignedAuthorization::new_unchecked(
        auth,
        0,
        U256::from(1),
        U256::from(1),
    ));
    tx
}

fn sample_seismic_with_bad_kem_key() -> TxSeismic {
    let mut tx = sample_seismic();
    tx.seismic_elements.encapsulated_key = Bytes::from_static(&[1, 2, 3]);
    tx
}

fn sample_eip1559() -> TxEip1559 {
    TxEip1559 { chain_id: 5124, nonce: 7, gas_limit: 21_000, ..Default::default() }
}

fn sample_eip2930() -> TxEip2930 {
    TxEip2930 { chain_id: 5124, nonce: 3, gas_price: 10, gas_limit: 21_000, ..Default::default() }
}

fn sample_legacy() -> TxLegacy {
    TxLegacy {
        chain_id: Some(5124),
        nonce: 5,
        gas_price: 20_000_000_000,
        gas_limit: 21_000,
        ..Default::default()
    }
}

fn assert_recovery_fails(envelope: &SeismicTxEnvelope) {
    assert!(envelope.recover_signer().is_err());
    assert!(envelope.recover_signer_unchecked().is_err());
}

/// A legacy transaction held as `SeismicSigned<SeismicTypedTransaction>` has the canonical
/// Ethereum encoding (`v` as 27/28/EIP-155) and a hash that matches it.
#[test]
fn legacy_ecdsa_signed_typed_transaction_matches_standard_ethereum() {
    let sig = Signature::test_signature();
    let std_signed = SignableTransaction::<Signature>::into_signed(sample_legacy(), sig);
    let mut std_buf = Vec::new();
    std_signed.eip2718_encode(&mut std_buf);

    let signed = SeismicSigned::<SeismicTypedTransaction>::new_unhashed(
        sample_legacy().into(),
        SeismicSignature::Ecdsa(sig),
    );
    let mut buf = Vec::new();
    SeismicSignedTx::eip2718_encode(&signed, &mut buf);
    assert_eq!(buf, std_buf);
    assert_eq!(SeismicSignedTx::eip2718_encoded_length(&signed), std_buf.len());
    assert_eq!(*signed.hash(), keccak256(&buf));
    assert_eq!(signed.hash(), std_signed.hash());

    let decoded = <SeismicTxEnvelope>::decode_2718(&mut buf.as_slice()).unwrap();
    assert_eq!(decoded, SeismicTxEnvelope::Legacy(std_signed));
    assert_eq!(SeismicTxEnvelope::try_from(signed).unwrap(), decoded);
}

/// The typed variants are unchanged: the enum-held form encodes and hashes exactly like the
/// envelope.
#[test]
fn typed_ecdsa_signed_typed_transaction_matches_envelope() {
    let sig = Signature::test_signature();
    let envelopes: [SeismicTxEnvelope; 3] = [
        SignableTransaction::<Signature>::into_signed(sample_eip2930(), sig).into(),
        SignableTransaction::<Signature>::into_signed(sample_eip1559(), sig).into(),
        SignableTransaction::<Signature>::into_signed(sample_seismic(), sig).into(),
    ];
    for envelope in envelopes {
        let signed = SeismicSigned::<SeismicTypedTransaction>::from(envelope.clone());
        let signed = SeismicSigned::<SeismicTypedTransaction>::new_unhashed(
            signed.tx().clone(),
            signed.signature().clone(),
        );
        let mut buf = Vec::new();
        SeismicSignedTx::eip2718_encode(&signed, &mut buf);
        assert_eq!(buf, envelope.encoded_2718());
        assert_eq!(SeismicSignedTx::eip2718_encoded_length(&signed), buf.len());
        assert_eq!(*signed.hash(), envelope.tx_hash());
        assert_eq!(*signed.hash(), keccak256(&buf));
    }
}

/// Recovery enforces the admission rules itself, so an envelope that did not come from RLP
/// (built with `into_signed`, or deserialized from JSON) cannot yield a sender for a
/// signature its transaction is not allowed to carry.
#[test]
fn recover_signer_rejects_unsupported_signatures() {
    // ML-DSA-65 on a 0x4A with a non-empty authorization list.
    let tx = sample_seismic_with_auth_list();
    let sig = pq_sign(&tx);
    let pq_with_auth = SeismicTxEnvelope::Seismic(tx.clone().into_signed(sig));
    assert_recovery_fails(&pq_with_auth);

    // The same transaction signed with ECDSA is fine.
    let ecdsa_with_auth = SeismicTxEnvelope::Seismic(
        tx.into_signed(SeismicSignature::Ecdsa(Signature::test_signature())),
    );
    assert!(ecdsa_with_auth.recover_signer().is_ok());
    assert!(ecdsa_with_auth.recover_signer_unchecked().is_ok());

    // A 0x4A whose `encapsulated_key` is not an ML-KEM-768 ciphertext, under either scheme.
    let tx = sample_seismic_with_bad_kem_key();
    let sig = pq_sign(&tx);
    assert_recovery_fails(&SeismicTxEnvelope::Seismic(tx.clone().into_signed(sig)));
    assert_recovery_fails(&SeismicTxEnvelope::Seismic(
        tx.into_signed(SeismicSignature::Ecdsa(Signature::test_signature())),
    ));

    // An ML-DSA-65 signature with the wrong key/signature widths.
    let tx = sample_eip1559();
    assert_recovery_fails(&SeismicTxEnvelope::Eip1559(
        tx.clone().into_signed(SeismicSignature::dummy_ml_dsa65()),
    ));

    // Valid ML-DSA-65 transactions still recover.
    let sig = pq_sign(&tx);
    let envelope = SeismicTxEnvelope::Eip1559(tx.into_signed(sig));
    assert_eq!(envelope.recover_signer().unwrap(), pq_address());
    assert_eq!(envelope.recover_signer_unchecked().unwrap(), pq_address());
    let tx = sample_eip2930();
    let sig = pq_sign(&tx);
    let envelope = SeismicTxEnvelope::Eip2930(tx.into_signed(sig));
    assert_eq!(envelope.recover_signer().unwrap(), pq_address());
    let tx = sample_seismic();
    let sig = pq_sign(&tx);
    let envelope = SeismicTxEnvelope::Seismic(tx.into_signed(sig));
    assert_eq!(envelope.recover_signer().unwrap(), pq_address());
    assert_eq!(envelope.recover_signer_unchecked().unwrap(), pq_address());

    // ECDSA-only variants are unaffected.
    let legacy: SeismicTxEnvelope =
        SignableTransaction::<Signature>::into_signed(sample_legacy(), Signature::test_signature())
            .into();
    assert!(legacy.recover_signer().is_ok());
}

#[cfg(feature = "serde")]
#[test]
fn json_requires_admissible_pq_fields_and_an_authentic_hash() {
    let tx = sample_seismic_with_auth_list();
    let sig = pq_sign(&tx);
    let envelope: SeismicTxEnvelope = SeismicTxEnvelope::Seismic(tx.into_signed(sig));
    let json = serde_json::to_value(envelope).unwrap();
    assert!(serde_json::from_value::<SeismicTxEnvelope>(json).is_err());

    let tx = sample_eip1559();
    let sig = pq_sign(&tx);
    let envelope: SeismicTxEnvelope = SeismicTxEnvelope::Eip1559(tx.into_signed(sig));
    let mut json = serde_json::to_value(envelope).unwrap();
    json["hash"] = serde_json::json!(B256::ZERO);
    assert!(serde_json::from_value::<SeismicTxEnvelope>(json).is_err());

    let envelope: SeismicTxEnvelope =
        SignableTransaction::<Signature>::into_signed(sample_legacy(), Signature::test_signature())
            .into();
    let mut json = serde_json::to_value(envelope).unwrap();
    json["signatureScheme"] = serde_json::json!("ml-dsa-65");
    assert!(serde_json::from_value::<SeismicTxEnvelope>(json).is_err());
}

#[test]
fn try_from_signed_typed_transaction_enforces_admission_rules() {
    fn convert(
        tx: impl Into<SeismicTypedTransaction>,
        sig: SeismicSignature,
    ) -> Result<SeismicTxEnvelope, alloy_rlp::Error> {
        SeismicSigned::<SeismicTypedTransaction>::new_unhashed(tx.into(), sig).try_into()
    }
    let ecdsa = || SeismicSignature::Ecdsa(Signature::test_signature());

    // ML-DSA-65 with the wrong key/signature widths.
    assert!(convert(sample_eip1559(), SeismicSignature::dummy_ml_dsa65()).is_err());
    assert!(convert(sample_eip2930(), SeismicSignature::dummy_ml_dsa65()).is_err());
    assert!(convert(sample_seismic(), SeismicSignature::dummy_ml_dsa65()).is_err());
    let full = pq_sign(&sample_eip1559());
    let pq = full.as_ml_dsa65().unwrap();
    let short_sig = PqSignature::new(pq.public_key().clone(), pq.signature().slice(1..));
    assert!(convert(sample_eip1559(), short_sig.into()).is_err());
    let short_key = PqSignature::new(pq.public_key().slice(1..), pq.signature().clone());
    assert!(convert(sample_eip1559(), short_key.into()).is_err());

    // A 0x4A whose `encapsulated_key` is not an ML-KEM-768 ciphertext, under either scheme.
    let bad_kem = sample_seismic_with_bad_kem_key();
    assert!(convert(bad_kem.clone(), pq_sign(&bad_kem)).is_err());
    assert!(convert(bad_kem, ecdsa()).is_err());

    // ML-DSA-65 on a type or shape that cannot carry it.
    assert!(convert(sample_legacy(), pq_sign(&sample_legacy())).is_err());
    let with_auth = sample_seismic_with_auth_list();
    assert!(convert(with_auth.clone(), pq_sign(&with_auth)).is_err());

    // Everything admissible still converts.
    assert!(convert(sample_legacy(), ecdsa()).unwrap().is_legacy());
    assert!(convert(sample_eip2930(), ecdsa()).unwrap().is_eip2930());
    assert!(convert(sample_eip2930(), pq_sign(&sample_eip2930())).unwrap().is_eip2930());
    assert!(convert(sample_eip1559(), ecdsa()).unwrap().is_eip1559());
    assert!(convert(sample_eip1559(), full).unwrap().is_eip1559());
    assert!(convert(sample_seismic(), ecdsa()).unwrap().as_seismic().is_some());
    assert!(convert(sample_seismic(), pq_sign(&sample_seismic())).unwrap().as_seismic().is_some());
    assert!(convert(with_auth, ecdsa()).unwrap().as_seismic().is_some());
}

/// A typed transaction whose signature fails to parse must be an error, not a legacy
/// transaction with a zero ECDSA signature and the typed fields dropped.
#[cfg(feature = "serde")]
#[test]
fn typed_json_with_bad_signature_is_not_retyped_as_legacy() {
    let tx = sample_eip2930();
    let sig = pq_sign(&tx);
    let eip2930 = SeismicTxEnvelope::Eip2930(tx.into_signed(sig));
    let tx = sample_seismic();
    let sig = pq_sign(&tx);
    let seismic = SeismicTxEnvelope::Seismic(tx.into_signed(sig));

    for envelope in [eip2930, seismic] {
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(serde_json::from_value::<SeismicTxEnvelope>(json.clone()).unwrap(), envelope);

        // A scheme this build does not know.
        let mut unknown_scheme = json.clone();
        unknown_scheme["signatureScheme"] = "fn-dsa-1024".into();
        assert!(serde_json::from_value::<SeismicTxEnvelope>(unknown_scheme).is_err());

        // A scheme without its public key.
        let mut no_public_key = json.clone();
        no_public_key.as_object_mut().unwrap().remove("pqPublicKey").unwrap();
        assert!(serde_json::from_value::<SeismicTxEnvelope>(no_public_key).is_err());

        // The pre-rename keys (`publicKey`, `signature`) are not an alias: a typed
        // transaction that uses them is an error, not a legacy or zero-signature one.
        let mut old_keys = json.clone();
        let object = old_keys.as_object_mut().unwrap();
        let public_key = object.remove("pqPublicKey").unwrap();
        let signature = object.remove("pqSignature").unwrap();
        object.insert("publicKey".to_string(), public_key);
        object.insert("signature".to_string(), signature);
        assert!(serde_json::from_value::<SeismicTxEnvelope>(old_keys).is_err());
    }
}

/// The untagged fallback still accepts what it is for: a legacy transaction with no `type`.
#[cfg(feature = "serde")]
#[test]
fn untagged_legacy_json_still_deserializes() {
    let legacy: SeismicTxEnvelope =
        SignableTransaction::<Signature>::into_signed(sample_legacy(), Signature::test_signature())
            .into();
    let mut json = serde_json::to_value(&legacy).unwrap();
    assert_eq!(json["type"], "0x0");
    assert_eq!(serde_json::from_value::<SeismicTxEnvelope>(json.clone()).unwrap(), legacy);

    json.as_object_mut().unwrap().remove("type");
    assert_eq!(serde_json::from_value::<SeismicTxEnvelope>(json).unwrap(), legacy);

    // Typed ECDSA JSON is unchanged.
    let typed: SeismicTxEnvelope = SignableTransaction::<Signature>::into_signed(
        sample_eip1559(),
        Signature::test_signature(),
    )
    .into();
    let json = serde_json::to_value(&typed).unwrap();
    assert_eq!(serde_json::from_value::<SeismicTxEnvelope>(json).unwrap(), typed);
}

#[cfg(feature = "serde")]
#[test]
fn into_eth_compat_preserves_hash_and_redacts_pq_signature_only() {
    let sk = TxSignatureScheme::signing_key_from_seed(&[9u8; 32]).unwrap();
    let tx = TxEip1559 {
        chain_id: 5124,
        nonce: 1,
        max_fee_per_gas: 100,
        max_priority_fee_per_gas: 10,
        gas_limit: 120_000,
        to: Address::repeat_byte(0x11).into(),
        value: U256::from(1u64),
        ..Default::default()
    };
    let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&tx);
    let pq_sig = SeismicSignature::ml_dsa65_sign(&sk, &prehash).unwrap();
    let full_env: SeismicTxEnvelope =
        SignableTransaction::<SeismicSignature>::into_signed(tx.clone(), pq_sig).into();
    let original_hash = full_env.tx_hash();

    // Full JSON includes zero sentinels AND PQ signature fields, and roundtrips
    let full_json = serde_json::to_value(&full_env).unwrap();
    assert_eq!(full_json["r"], "0x0");
    assert_eq!(full_json["s"], "0x0");
    assert_eq!(full_json["v"], "0x0");
    assert_eq!(full_json["yParity"], "0x0");
    assert_eq!(full_json["signatureScheme"], crate::ML_DSA_65_SCHEME_NAME);
    assert!(full_json.get("pqPublicKey").is_some());
    assert!(full_json.get("pqSignature").is_some());
    // No bare `signature` key: ethers v6 parses one as an ECDSA signature and throws.
    assert!(full_json.get("publicKey").is_none());
    assert!(full_json.get("signature").is_none());
    assert_eq!(serde_json::from_value::<SeismicTxEnvelope>(full_json).unwrap(), full_env);

    // Eth-compat view preserves exact tx_hash while emitting ONLY zero sentinels
    let compat_env = full_env.into_eth_compat();
    assert_eq!(compat_env.tx_hash(), original_hash);
    let compat_json = serde_json::to_value(&compat_env).unwrap();
    assert_eq!(compat_json["hash"], format!("{original_hash:?}"));
    assert_eq!(compat_json["r"], "0x0");
    assert_eq!(compat_json["s"], "0x0");
    assert_eq!(compat_json["v"], "0x0");
    assert_eq!(compat_json["yParity"], "0x0");
    for key in ["signatureScheme", "pqPublicKey", "pqSignature", "publicKey", "signature"] {
        assert!(compat_json.get(key).is_none(), "redacted JSON must omit {key}");
    }

    // ECDSA envelope is untouched by into_eth_compat
    let ecdsa_sig = Signature::test_signature();
    let ecdsa_env: SeismicTxEnvelope =
        SignableTransaction::<Signature>::into_signed(tx, ecdsa_sig).into();
    assert_eq!(ecdsa_env.clone().into_eth_compat(), ecdsa_env);
}
