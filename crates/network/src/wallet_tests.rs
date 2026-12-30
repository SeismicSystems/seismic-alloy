use super::*;
use crate::SeismicReth;
use alloy_consensus::{
    transaction::SignerRecoverable, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
};
use alloy_eip7702::{Authorization, SignedAuthorization};
use alloy_network::TxSigner;
use alloy_primitives::U256;
use alloy_signer_local::PrivateKeySigner;
use seismic_alloy_consensus::{SeismicTypedTransaction, TxSeismic, TxSeismicElements};

#[test]
fn default_signer_is_optional_until_registered() {
    let mut wallet = SeismicWallet::<SeismicReth>::default();
    assert!(wallet.default_signer().is_none());
    wallet.register_default_signer(pq_signer());
    assert!(wallet.default_signer().unwrap().is_pq());
}

fn pq_signer() -> PqSigner {
    PqSigner::from_seed(&[7u8; 32]).unwrap()
}

fn ecdsa_signer() -> EcdsaSigner<PrivateKeySigner> {
    let pk: PrivateKeySigner =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
    EcdsaSigner::new(pk)
}

#[tokio::test]
async fn pq_signer_accepts_2930_1559_and_empty_auth_seismic() {
    let signer = pq_signer();
    let mut tx2930 = TxEip2930 { chain_id: 5124, ..Default::default() };
    let sig = signer.sign_transaction(&mut tx2930).await.unwrap();
    assert!(sig.is_pq());

    let mut tx1559 = TxEip1559 { chain_id: 5124, ..Default::default() };
    let sig = signer.sign_transaction(&mut tx1559).await.unwrap();
    assert!(sig.is_pq());

    let mut tx_seismic_v0 = TxSeismic { chain_id: 5124, ..Default::default() };
    let sig = signer.sign_transaction(&mut tx_seismic_v0).await.unwrap();
    assert!(sig.is_pq());

    let mut tx_seismic_v2 = TxSeismic {
        chain_id: 5124,
        seismic_elements: TxSeismicElements { message_version: 2, ..Default::default() },
        ..Default::default()
    };
    let sig = signer.sign_transaction(&mut tx_seismic_v2).await.unwrap();
    assert!(sig.is_pq());
}

#[tokio::test]
async fn pq_signer_rejects_legacy_4844_7702_and_auth_lists() {
    let signer = pq_signer();

    let mut legacy = TxLegacy { chain_id: Some(5124), ..Default::default() };
    assert!(signer.sign_transaction(&mut legacy).await.is_err());

    let mut tx4844 = TxEip4844 { chain_id: 5124, ..Default::default() };
    assert!(signer.sign_transaction(&mut tx4844).await.is_err());

    let mut tx7702 = TxEip7702 { chain_id: 5124, ..Default::default() };
    assert!(signer.sign_transaction(&mut tx7702).await.is_err());

    let auth = SignedAuthorization::new_unchecked(
        Authorization { chain_id: U256::from(5124), address: Address::repeat_byte(0x11), nonce: 0 },
        0,
        U256::from(1),
        U256::from(1),
    );

    let mut seismic_v0_auth =
        TxSeismic { chain_id: 5124, authorization_list: vec![auth.clone()], ..Default::default() };
    assert!(signer.sign_transaction(&mut seismic_v0_auth).await.is_err());

    let mut seismic_v2_auth = TxSeismic {
        chain_id: 5124,
        seismic_elements: TxSeismicElements { message_version: 2, ..Default::default() },
        authorization_list: vec![auth],
        ..Default::default()
    };
    assert!(signer.sign_transaction(&mut seismic_v2_auth).await.is_err());
}

#[tokio::test]
async fn ecdsa_signer_signs_all_transaction_types() {
    let signer = ecdsa_signer();
    let addr = signer.address();
    let wallet = SeismicWallet::<SeismicReth>::new(signer);
    assert!(!wallet.is_default_pq());

    let legacy = SeismicTypedTransaction::Legacy(TxLegacy {
        chain_id: Some(5124),
        gas_limit: 21_000,
        ..Default::default()
    });
    let env = wallet.sign_transaction_from(addr, legacy).await.unwrap();
    assert!(env.signature().is_ecdsa());
    assert_eq!(env.recover_signer().unwrap(), addr);

    let tx2930 = SeismicTypedTransaction::Eip2930(TxEip2930 {
        chain_id: 5124,
        gas_limit: 21_000,
        ..Default::default()
    });
    let env = wallet.sign_transaction_from(addr, tx2930).await.unwrap();
    assert!(env.signature().is_ecdsa());
    assert_eq!(env.recover_signer().unwrap(), addr);

    let tx1559 = SeismicTypedTransaction::Eip1559(TxEip1559 {
        chain_id: 5124,
        gas_limit: 21_000,
        ..Default::default()
    });
    let env = wallet.sign_transaction_from(addr, tx1559).await.unwrap();
    assert!(env.signature().is_ecdsa());
    assert_eq!(env.recover_signer().unwrap(), addr);

    let tx7702 = SeismicTypedTransaction::Eip7702(TxEip7702 {
        chain_id: 5124,
        gas_limit: 21_000,
        ..Default::default()
    });
    let env = wallet.sign_transaction_from(addr, tx7702).await.unwrap();
    assert!(env.signature().is_ecdsa());
    assert_eq!(env.recover_signer().unwrap(), addr);

    let auth = SignedAuthorization::new_unchecked(
        Authorization { chain_id: U256::from(5124), address: Address::repeat_byte(0x11), nonce: 0 },
        0,
        U256::from(1),
        U256::from(1),
    );
    let tx_seismic = SeismicTypedTransaction::Seismic(TxSeismic {
        chain_id: 5124,
        gas_limit: 100_000,
        seismic_elements: TxSeismicElements { message_version: 2, ..Default::default() },
        authorization_list: vec![auth],
        ..Default::default()
    });
    let env = wallet.sign_transaction_from(addr, tx_seismic).await.unwrap();
    assert!(env.signature().is_ecdsa());
    assert_eq!(env.recover_signer().unwrap(), addr);
    assert!(SeismicReth::to_typed_data_request(&env).is_none());
}

#[tokio::test]
async fn wallet_supports_mixed_pq_and_ecdsa_signers() {
    let pq = pq_signer();
    let pq_addr = pq.address();
    let ecdsa = ecdsa_signer();
    let ecdsa_addr = ecdsa.address();

    let mut wallet = SeismicWallet::<SeismicReth>::new(pq);
    wallet.register_signer(ecdsa);

    assert!(wallet.is_pq_signer(pq_addr));
    assert!(!wallet.is_pq_signer(ecdsa_addr));

    let tx = SeismicTypedTransaction::Eip1559(TxEip1559 {
        chain_id: 5124,
        gas_limit: 200_000,
        ..Default::default()
    });
    let pq_env = wallet.sign_transaction_from(pq_addr, tx.clone()).await.unwrap();
    assert!(pq_env.signature().is_pq());
    assert_eq!(pq_env.recover_signer().unwrap(), pq_addr);

    let ecdsa_env = wallet.sign_transaction_from(ecdsa_addr, tx).await.unwrap();
    assert!(ecdsa_env.signature().is_ecdsa());
    assert_eq!(ecdsa_env.recover_signer().unwrap(), ecdsa_addr);
}
