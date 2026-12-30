//! Classic suite: the signed tests under classical signing.
//!
//! Seismic has one classical scheme, secp256k1 ECDSA. A wallet takes it as any
//! `Signer<Signature>` (`SeismicWallet::from_ecdsa_signer`, or an `EcdsaSigner` given to
//! `SeismicWallet::new`); the tests use a local key. Both ways of signing a `0x4A` run under it:
//! raw RLP, and EIP-712 typed data in `shielded::test_call_ext_eip712_*`.
//!
//! Against a node that predates ML-KEM-768 calldata encryption, `ecdsa::transparent` passes in
//! full and `ecdsa::shielded` cannot pass.

mod ecdsa {
    signing_method_tests!(crate::tests::SigningMethod::Ecdsa);
}
