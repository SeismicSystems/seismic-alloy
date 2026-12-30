//! Dual ECDSA + post-quantum (ML-DSA-65) transaction signatures.
//!
//! Typed transactions that support post-quantum signatures (EIP-2930 `0x01`,
//! EIP-1559 `0x02`, and Seismic `0x4A`) carry either a classical secp256k1
//! ECDSA signature or an ML-DSA-65 signature:
//!
//! ```text
//! ECDSA:     type_byte ‖ rlp([tx fields…, y_parity, r, s])
//! ML-DSA-65: type_byte ‖ rlp([tx fields…, [0x01, public_key, signature]])
//! ```
//!
//! Legacy (`0x00`), EIP-4844 (`0x03`), and EIP-7702 (`0x04`) transactions are
//! ECDSA-only. For ML-DSA-65 signatures, the sender is
//! `keccak256(public_key)[12..]`.

#[cfg(feature = "serde")]
mod serde;
mod signed;
#[cfg(test)]
mod tests;

pub(crate) use signed::seismic_tx_hash;
pub use signed::{
    seismic_eip2718_encode, seismic_eip2718_encoded_length, SeismicSignable, SeismicSigned,
    SeismicSignedTx,
};

use crate::{InputDecryptionElements, TxSeismicElements, SEISMIC_TX_TYPE_ID};
use alloy_consensus::{crypto::RecoveryError, Transaction};
use alloy_primitives::{keccak256, Address, Bytes, Signature, B256, U256};
use alloy_rlp::{BufMut, Decodable, Encodable, Header};
use seismic_crypto::pq::{MlDsa65, SignatureScheme};
type MlDsa65SigningKey = <MlDsa65 as SignatureScheme>::SigningKey;

/// Wire RLP scheme identifier for ML-DSA-65 (FIPS 204) transaction signatures.
pub const ML_DSA_65_SCHEME_ID: u8 = 0x01;

/// JSON-RPC `signatureScheme` identifier for ML-DSA-65 transaction signatures.
pub const ML_DSA_65_SCHEME_NAME: &str = "ml-dsa-65";

/// Additional intrinsic gas charged for an ML-DSA-65 transaction signature
/// (`(PUBLIC_KEY_LEN + SIGNATURE_LEN) * 16 = 84_176`).
pub const ML_DSA_65_SIGNATURE_GAS: u64 =
    (MlDsa65::PUBLIC_KEY_LEN + MlDsa65::SIGNATURE_LEN) as u64 * 16;

/// A post-quantum (ML-DSA-65) transaction signature together with the public key that made it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct PqSignature {
    public_key: Bytes,
    signature: Bytes,
}

impl PqSignature {
    /// Public-key byte width in the active chain format.
    pub const PUBLIC_KEY_LEN: usize = MlDsa65::PUBLIC_KEY_LEN;
    /// Signature byte width in the active chain format.
    pub const SIGNATURE_LEN: usize = MlDsa65::SIGNATURE_LEN;

    /// Wraps an encoded public key and signature without checking them.
    pub const fn new(public_key: Bytes, signature: Bytes) -> Self {
        Self { public_key, signature }
    }

    /// Checks the raw wire widths before using the signature at a non-RLP boundary.
    pub fn has_valid_lengths(&self) -> bool {
        self.public_key.len() == MlDsa65::PUBLIC_KEY_LEN &&
            self.signature.len() == MlDsa65::SIGNATURE_LEN
    }

    /// Signs `prehash` with `signing_key`.
    pub fn sign(
        signing_key: &MlDsa65SigningKey,
        prehash: &B256,
    ) -> Result<Self, seismic_crypto::CryptoError> {
        Ok(Self {
            public_key: MlDsa65::public_key(signing_key).into(),
            signature: MlDsa65::sign(signing_key, prehash.as_slice())?.into(),
        })
    }

    /// The encoded public key.
    pub const fn public_key(&self) -> &Bytes {
        &self.public_key
    }

    /// The encoded signature.
    pub const fn signature(&self) -> &Bytes {
        &self.signature
    }

    /// The address of the carried public key. Says nothing about whether the
    /// signature is valid; see [`Self::recover_signer`].
    pub fn signer(&self) -> Address {
        address_from_public_key(&self.public_key)
    }

    /// Verifies the signature over `prehash` and returns the signer's address.
    pub fn recover_signer(&self, prehash: &B256) -> Result<Address, RecoveryError> {
        if MlDsa65::verify(&self.public_key, prehash.as_slice(), &self.signature) {
            Ok(self.signer())
        } else {
            Err(RecoveryError::new())
        }
    }

    /// Length of the two RLP byte strings [`Self::rlp_encode`] writes (without outer list header or
    /// scheme id).
    pub fn rlp_len(&self) -> usize {
        self.public_key.length() + self.signature.length()
    }

    /// Writes the public key and the signature as two RLP byte strings (without outer list header
    /// or scheme id).
    pub fn rlp_encode(&self, out: &mut dyn BufMut) {
        self.public_key.encode(out);
        self.signature.encode(out);
    }

    /// Reads what [`Self::rlp_encode`] wrote. Rejects any public key or
    /// signature that is not exactly the scheme's length, so each signed
    /// transaction has one encoding.
    pub fn rlp_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let public_key = Bytes::decode(buf)?;
        let signature = Bytes::decode(buf)?;
        if public_key.len() != MlDsa65::PUBLIC_KEY_LEN {
            return Err(alloy_rlp::Error::Custom("invalid public key length"));
        }
        if signature.len() != MlDsa65::SIGNATURE_LEN {
            return Err(alloy_rlp::Error::Custom("invalid signature length"));
        }
        Ok(Self { public_key, signature })
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for PqSignature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut public_key = vec![0u8; MlDsa65::PUBLIC_KEY_LEN];
        let mut signature = vec![0u8; MlDsa65::SIGNATURE_LEN];
        u.fill_buffer(&mut public_key)?;
        u.fill_buffer(&mut signature)?;
        Ok(Self::new(public_key.into(), signature.into()))
    }
}

/// A Seismic transaction signature: either classical Ethereum secp256k1 ECDSA or post-quantum
/// ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SeismicSignature {
    /// Classical Ethereum secp256k1 ECDSA signature (`y_parity / v, r, s`).
    Ecdsa(Signature),
    /// Post-quantum ML-DSA-65 (FIPS 204) signature carrying `(public_key, signature)`.
    MlDsa65(PqSignature),
}

impl Default for SeismicSignature {
    /// Defaults to a dummy ECDSA signature so unsigned simulations (`eth_call` / `eth_estimateGas`)
    /// do not incur post-quantum signature gas unless explicitly signed with ML-DSA-65.
    fn default() -> Self {
        Self::dummy_ecdsa()
    }
}

impl From<Signature> for SeismicSignature {
    fn from(sig: Signature) -> Self {
        Self::Ecdsa(sig)
    }
}

impl From<PqSignature> for SeismicSignature {
    fn from(sig: PqSignature) -> Self {
        Self::MlDsa65(sig)
    }
}

impl SeismicSignature {
    /// Returns `true` if this is a post-quantum (`MlDsa65`) signature.
    pub const fn is_pq(&self) -> bool {
        matches!(self, Self::MlDsa65(_))
    }

    /// Returns `true` if this is a classical ECDSA signature.
    pub const fn is_ecdsa(&self) -> bool {
        matches!(self, Self::Ecdsa(_))
    }

    /// Returns the inner ECDSA [`Signature`] if this is [`Self::Ecdsa`].
    pub const fn as_ecdsa(&self) -> Option<&Signature> {
        match self {
            Self::Ecdsa(sig) => Some(sig),
            Self::MlDsa65(_) => None,
        }
    }

    /// Returns the inner [`PqSignature`] if this is [`Self::MlDsa65`].
    pub const fn as_ml_dsa65(&self) -> Option<&PqSignature> {
        match self {
            Self::Ecdsa(_) => None,
            Self::MlDsa65(sig) => Some(sig),
        }
    }

    /// Returns a zeroed placeholder ECDSA signature.
    pub const fn dummy_ecdsa() -> Self {
        Self::Ecdsa(Signature::new(U256::ZERO, U256::ZERO, false))
    }

    /// Returns an empty placeholder ML-DSA-65 signature.
    pub fn dummy_ml_dsa65() -> Self {
        Self::MlDsa65(PqSignature::default())
    }

    /// Returns an Ethereum-compatible view of this signature for default JSON-RPC responses.
    ///
    /// For [`Self::MlDsa65`], strips the public key and signature bytes so JSON serialization emits
    /// only the zero sentinel fields (`r`, `s`, `v`, `yParity`). For [`Self::Ecdsa`], returns a
    /// clone unchanged.
    pub fn redacted_for_eth_compat(&self) -> Self {
        match self {
            Self::Ecdsa(sig) => Self::Ecdsa(*sig),
            Self::MlDsa65(_) => Self::MlDsa65(PqSignature::default()),
        }
    }

    /// Signs `prehash` with an ML-DSA-65 `signing_key`.
    pub fn ml_dsa65_sign(
        signing_key: &MlDsa65SigningKey,
        prehash: &B256,
    ) -> Result<Self, seismic_crypto::CryptoError> {
        PqSignature::sign(signing_key, prehash).map(Self::MlDsa65)
    }

    /// Additional intrinsic gas charged for this signature scheme (`0` for ECDSA,
    /// [`ML_DSA_65_SIGNATURE_GAS`] for ML-DSA-65).
    pub const fn intrinsic_gas(&self) -> u64 {
        match self {
            Self::Ecdsa(_) => 0,
            Self::MlDsa65(_) => ML_DSA_65_SIGNATURE_GAS,
        }
    }

    /// Checks whether the signature has valid wire lengths for its scheme.
    pub fn has_valid_lengths(&self) -> bool {
        match self {
            Self::Ecdsa(_) => true,
            Self::MlDsa65(sig) => sig.has_valid_lengths(),
        }
    }

    /// Verifies the signature over `prehash` and returns the signer's address (enforcing EIP-2
    /// low-s for ECDSA).
    pub fn recover_signer(&self, prehash: &B256) -> Result<Address, RecoveryError> {
        match self {
            Self::Ecdsa(sig) => alloy_consensus::crypto::secp256k1::recover_signer(sig, *prehash),
            Self::MlDsa65(sig) => sig.recover_signer(prehash),
        }
    }

    /// Verifies the signature over `prehash` without EIP-2 low-s enforcement on ECDSA.
    pub fn recover_signer_unchecked(&self, prehash: &B256) -> Result<Address, RecoveryError> {
        match self {
            Self::Ecdsa(sig) => {
                alloy_consensus::crypto::secp256k1::recover_signer_unchecked(sig, *prehash)
            }
            Self::MlDsa65(sig) => sig.recover_signer(prehash),
        }
    }

    /// Length of the trailing signature items encoded by [`Self::rlp_encode_typed`].
    pub fn rlp_len_typed(&self) -> usize {
        match self {
            Self::Ecdsa(sig) => sig.rlp_rs_len() + sig.v().length(),
            Self::MlDsa65(pq) => {
                let inner_len = ML_DSA_65_SCHEME_ID.length() + pq.rlp_len();
                Header { list: true, payload_length: inner_len }.length_with_payload()
            }
        }
    }

    /// Encodes the trailing signature items for a typed EIP-2718 transaction:
    /// - `Ecdsa`: standard 3 items `y_parity, r, s`
    /// - `MlDsa65`: single RLP list `[0x01, public_key, signature]`
    pub fn rlp_encode_typed(&self, out: &mut dyn BufMut) {
        match self {
            Self::Ecdsa(sig) => sig.write_rlp_vrs(out, sig.v()),
            Self::MlDsa65(pq) => {
                let inner_len = ML_DSA_65_SCHEME_ID.length() + pq.rlp_len();
                Header { list: true, payload_length: inner_len }.encode(out);
                ML_DSA_65_SCHEME_ID.encode(out);
                pq.rlp_encode(out);
            }
        }
    }

    /// Decodes the trailing signature items of a typed EIP-2718 transaction.
    ///
    /// Peeks the next byte:
    /// - `>= 0xc0` (RLP list): decodes `[scheme_id, public_key, signature]` (rejected when
    ///   `!allow_pq`, on unknown `scheme_id`, invalid key/sig widths, or trailing list bytes).
    /// - `< 0xc0`: decodes standard ECDSA `(y_parity, r, s)`.
    pub fn rlp_decode_typed(buf: &mut &[u8], allow_pq: bool) -> alloy_rlp::Result<Self> {
        let Some(&first) = buf.first() else {
            return Err(alloy_rlp::Error::InputTooShort);
        };
        if first >= 0xc0 {
            if !allow_pq {
                return Err(alloy_rlp::Error::Custom(
                    "post-quantum signature not supported for this transaction type",
                ));
            }
            let header = Header::decode(buf)?;
            if !header.list {
                return Err(alloy_rlp::Error::UnexpectedString);
            }
            if buf.len() < header.payload_length {
                return Err(alloy_rlp::Error::InputTooShort);
            }
            let (mut payload, rest) = buf.split_at(header.payload_length);
            *buf = rest;

            let scheme_id = u8::decode(&mut payload)?;
            match scheme_id {
                ML_DSA_65_SCHEME_ID => {
                    let pq = PqSignature::rlp_decode(&mut payload)?;
                    if !payload.is_empty() {
                        return Err(alloy_rlp::Error::ListLengthMismatch {
                            expected: header.payload_length,
                            got: header.payload_length - payload.len(),
                        });
                    }
                    Ok(Self::MlDsa65(pq))
                }
                _ => Err(alloy_rlp::Error::Custom("unsupported post-quantum signature scheme")),
            }
        } else {
            Signature::decode_rlp_vrs(buf, bool::decode).map(Self::Ecdsa)
        }
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for SeismicSignature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        if bool::arbitrary(u)? {
            Ok(Self::MlDsa65(PqSignature::arbitrary(u)?))
        } else {
            Ok(Self::Ecdsa(Signature::arbitrary(u)?))
        }
    }
}

/// Whether the transaction's type and shape allow a post-quantum (ML-DSA-65) signature: EIP-2930
/// (`0x01`), EIP-1559 (`0x02`), or Seismic (`0x4A`) with an empty authorization list.
fn pq_signature_allowed(tx: &impl Transaction) -> bool {
    matches!(tx.ty(), 1 | 2 | SEISMIC_TX_TYPE_ID) &&
        tx.authorization_list().is_none_or(|list| list.is_empty())
}

/// Whether the transaction can carry a post-quantum (ML-DSA-65) signature on this chain.
///
/// Only EIP-2930 (`0x01`), EIP-1559 (`0x02`), and Seismic (`0x4A`, with an empty authorization
/// list and a valid ML-KEM-768 `encapsulated_key`) accept ML-DSA-65 signatures.
pub fn supports_pq_signature(tx: &(impl Transaction + InputDecryptionElements)) -> bool {
    matches!(tx.ty(), 1 | 2) ||
        (tx.ty() == SEISMIC_TX_TYPE_ID &&
            tx.authorization_list().is_none_or(|list| list.is_empty()) &&
            tx.get_decryption_elements().is_ok_and(|e| {
                e.encapsulated_key.len() == TxSeismicElements::ENCAPSULATED_KEY_LEN
            }))
}

/// Whether the transaction can carry `signature` on this chain.
///
/// - ECDSA is accepted on all standard transaction types (`0x00`, `0x01`, `0x02`, `0x03`, `0x04`)
///   and on Seismic (`0x4A`) transactions with a valid ML-KEM-768 `encapsulated_key`.
/// - ML-DSA-65 requires valid key/signature widths and [`supports_pq_signature`].
pub fn supports_signature(
    tx: &(impl Transaction + InputDecryptionElements),
    signature: &SeismicSignature,
) -> bool {
    match signature {
        SeismicSignature::Ecdsa(_) => {
            tx.ty() != SEISMIC_TX_TYPE_ID ||
                tx.get_decryption_elements().is_ok_and(|e| {
                    e.encapsulated_key.len() == TxSeismicElements::ENCAPSULATED_KEY_LEN
                })
        }
        SeismicSignature::MlDsa65(pq) => pq.has_valid_lengths() && supports_pq_signature(tx),
    }
}

/// The account address controlled by `public_key` (`keccak256(public_key)[12..]`).
pub fn address_from_public_key(public_key: &[u8]) -> Address {
    Address::from_word(keccak256(public_key))
}
