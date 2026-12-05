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

use crate::{InputDecryptionElements, TxSeismic, TxSeismicElements, SEISMIC_TX_TYPE_ID};
use alloy_consensus::{
    crypto::RecoveryError,
    transaction::{RlpEcdsaDecodableTx, RlpEcdsaEncodableTx, TxHashable},
    SignableTransaction, Signed, Transaction, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant,
    TxEip4844WithSidecar, TxEip7702, TxLegacy,
};
use alloy_eips::eip2718::LEGACY_TX_TYPE_ID;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxHash, B256, U256};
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    pub fn sign(signing_key: &MlDsa65SigningKey, prehash: &B256) -> Self {
        Self {
            public_key: MlDsa65::public_key(signing_key).into(),
            signature: MlDsa65::sign(signing_key, prehash.as_slice()).into(),
        }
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
    pub fn ml_dsa65_sign(signing_key: &MlDsa65SigningKey, prehash: &B256) -> Self {
        Self::MlDsa65(PqSignature::sign(signing_key, prehash))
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

#[cfg(feature = "serde")]
mod serde_seismic_signature {
    use super::{PqSignature, SeismicSignature, ML_DSA_65_SCHEME_NAME};
    use alloy_primitives::{Bytes, Signature};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct EthCompatSentinelJson {
        r: &'static str,
        s: &'static str,
        v: &'static str,
        y_parity: &'static str,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct MlDsa65JsonSer<'a> {
        r: &'static str,
        s: &'static str,
        v: &'static str,
        y_parity: &'static str,
        signature_scheme: &'static str,
        pq_public_key: &'a Bytes,
        pq_signature: &'a Bytes,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum HumanReadableDe {
        MlDsa65 {
            #[serde(default, rename = "signatureScheme")]
            signature_scheme: Option<String>,
            #[serde(rename = "pqPublicKey")]
            public_key: Bytes,
            #[serde(rename = "pqSignature")]
            signature: Bytes,
        },
        SchemeOnly {
            #[serde(rename = "signatureScheme")]
            signature_scheme: String,
        },
        PartialPublicKey {
            #[serde(rename = "pqPublicKey")]
            _field: serde::de::IgnoredAny,
        },
        PartialSignature {
            #[serde(rename = "pqSignature")]
            _field: serde::de::IgnoredAny,
        },
        Ecdsa(Signature),
    }

    #[derive(Serialize, Deserialize)]
    enum BinaryRepr {
        Ecdsa(Signature),
        MlDsa65(PqSignature),
    }

    fn decoded_pq<E: serde::de::Error>(pq: PqSignature) -> Result<SeismicSignature, E> {
        if !pq.has_valid_lengths() {
            return Err(E::custom("invalid ML-DSA-65 public key or signature width"));
        }
        Ok(SeismicSignature::MlDsa65(pq))
    }

    impl Serialize for SeismicSignature {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            if !serializer.is_human_readable() {
                let repr = match self {
                    Self::Ecdsa(sig) => BinaryRepr::Ecdsa(*sig),
                    Self::MlDsa65(pq) => BinaryRepr::MlDsa65(pq.clone()),
                };
                return repr.serialize(serializer);
            }
            match self {
                Self::Ecdsa(sig) => sig.serialize(serializer),
                Self::MlDsa65(pq) if pq.public_key().is_empty() && pq.signature().is_empty() => {
                    EthCompatSentinelJson { r: "0x0", s: "0x0", v: "0x0", y_parity: "0x0" }
                        .serialize(serializer)
                }
                Self::MlDsa65(pq) => MlDsa65JsonSer {
                    r: "0x0",
                    s: "0x0",
                    v: "0x0",
                    y_parity: "0x0",
                    signature_scheme: ML_DSA_65_SCHEME_NAME,
                    pq_public_key: pq.public_key(),
                    pq_signature: pq.signature(),
                }
                .serialize(serializer),
            }
        }
    }

    impl<'de> Deserialize<'de> for SeismicSignature {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            if !deserializer.is_human_readable() {
                return match BinaryRepr::deserialize(deserializer)? {
                    BinaryRepr::Ecdsa(sig) => Ok(Self::Ecdsa(sig)),
                    BinaryRepr::MlDsa65(pq) => decoded_pq(pq),
                };
            }
            match HumanReadableDe::deserialize(deserializer)? {
                HumanReadableDe::MlDsa65 { signature_scheme, public_key, signature } => {
                    if let Some(scheme) = signature_scheme {
                        if scheme != ML_DSA_65_SCHEME_NAME {
                            return Err(serde::de::Error::custom(format!(
                                "unsupported signatureScheme: {scheme}"
                            )));
                        }
                    }
                    decoded_pq(PqSignature::new(public_key, signature))
                }
                HumanReadableDe::SchemeOnly { signature_scheme } => {
                    if signature_scheme == ML_DSA_65_SCHEME_NAME {
                        Err(serde::de::Error::custom(
                            "missing pqPublicKey or pqSignature for ml-dsa-65",
                        ))
                    } else {
                        Err(serde::de::Error::custom(format!(
                            "unsupported signatureScheme: {signature_scheme}"
                        )))
                    }
                }
                HumanReadableDe::PartialPublicKey { .. } |
                HumanReadableDe::PartialSignature { .. } => {
                    Err(serde::de::Error::custom("incomplete PQ signature"))
                }
                HumanReadableDe::Ecdsa(sig) => Ok(Self::Ecdsa(sig)),
            }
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

/// A transaction with a [`SeismicSignature`] and its hash.
pub type SeismicSigned<T> = Signed<T, SeismicSignature>;

/// A transaction type that can be signed with a [`SeismicSignature`].
pub trait SeismicSignable:
    RlpEcdsaEncodableTx + SignableTransaction<SeismicSignature> + TxHashable<SeismicSignature>
{
}

impl<T> SeismicSignable for T where
    T: RlpEcdsaEncodableTx + SignableTransaction<SeismicSignature> + TxHashable<SeismicSignature>
{
}

fn rlp_header_ml_dsa65<T: RlpEcdsaEncodableTx>(tx: &T, signature: &SeismicSignature) -> Header {
    Header {
        list: true,
        payload_length: tx.rlp_encoded_fields_length() + signature.rlp_len_typed(),
    }
}

fn encoded_len_with_type<T: RlpEcdsaEncodableTx>(
    tx: &T,
    signature: &SeismicSignature,
    ty: u8,
) -> usize {
    match signature {
        // The type's own length, to match `encode_with_type`.
        SeismicSignature::Ecdsa(sig) => tx.eip2718_encoded_length(sig),
        SeismicSignature::MlDsa65(_) => {
            usize::from(ty != LEGACY_TX_TYPE_ID) +
                rlp_header_ml_dsa65(tx, signature).length_with_payload()
        }
    }
}

fn encode_with_type<T: RlpEcdsaEncodableTx>(
    tx: &T,
    signature: &SeismicSignature,
    ty: u8,
    out: &mut dyn BufMut,
) {
    match signature {
        // The type's own encoding, not the generic one: legacy transactions have no type byte
        // and write `v` as 27/28/EIP-155, and a transaction enum encodes as its variant.
        SeismicSignature::Ecdsa(sig) => tx.eip2718_encode_with_type(sig, ty, out),
        SeismicSignature::MlDsa65(_) => {
            if ty != LEGACY_TX_TYPE_ID {
                out.put_u8(ty);
            }
            rlp_header_ml_dsa65(tx, signature).encode(out);
            tx.rlp_encode_fields(out);
            signature.rlp_encode_typed(out);
        }
    }
}

/// Length of [`seismic_eip2718_encode`]'s output.
pub fn seismic_eip2718_encoded_length<T: RlpEcdsaEncodableTx>(
    tx: &T,
    signature: &SeismicSignature,
) -> usize {
    encoded_len_with_type(tx, signature, tx.ty())
}

/// Writes the signed EIP-2718 encoding of `tx`:
/// - `Ecdsa`: standard Ethereum `type_byte ‖ rlp([tx fields…, y_parity/v, r, s])`
/// - `MlDsa65`: `type_byte ‖ rlp([tx fields…, [0x01, public_key, signature]])`
///
/// Legacy transactions omit `type_byte`.
pub fn seismic_eip2718_encode<T: RlpEcdsaEncodableTx>(
    tx: &T,
    signature: &SeismicSignature,
    out: &mut dyn BufMut,
) {
    encode_with_type(tx, signature, tx.ty(), out)
}

/// Hash of the signed encoding. The body of every [`TxHashable<SeismicSignature>`] impl.
pub(crate) fn seismic_tx_hash<T: RlpEcdsaEncodableTx>(
    tx: &T,
    signature: &SeismicSignature,
    ty: u8,
) -> TxHash {
    match signature {
        // The type's own hash: a blob transaction's hash does not cover its sidecar.
        SeismicSignature::Ecdsa(sig) => RlpEcdsaEncodableTx::tx_hash_with_type(tx, sig, ty),
        SeismicSignature::MlDsa65(_) => {
            let mut buf = Vec::with_capacity(encoded_len_with_type(tx, signature, ty));
            encode_with_type(tx, signature, ty, &mut buf);
            keccak256(buf)
        }
    }
}

/// The encoding, decoding and sender recovery methods of a [`SeismicSigned`] transaction.
///
/// These mirror the inherent methods alloy gives `Signed<T, Signature>`.
pub trait SeismicSignedTx<T>: Sized {
    /// Splits into the transaction, its signature and its hash.
    fn into_parts(self) -> (T, SeismicSignature, B256);

    /// Length of [`Self::eip2718_encode`]'s output.
    fn eip2718_encoded_length(&self) -> usize;

    /// Writes the EIP-2718 signed encoding of the transaction.
    fn eip2718_encode(&self, out: &mut dyn BufMut);

    /// Decodes the RLP payload of a typed transaction (without the leading EIP-2718 type byte).
    ///
    /// Accepts either ECDSA `(y_parity, r, s)` or, when the transaction type supports post-quantum
    /// signatures (`0x01`, `0x02`, `0x4A` with empty authorization list), `[0x01, pk, sig]`.
    fn rlp_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self>
    where
        T: RlpEcdsaDecodableTx + Transaction;

    /// Verifies the signature and returns the sender (with EIP-2 low-s enforcement for ECDSA).
    ///
    /// Fails for an ML-DSA-65 signature on a transaction that cannot carry one (any type other
    /// than `0x01`, `0x02`, `0x4A`, or a `0x4A` with a non-empty authorization list).
    fn recover_signer(&self) -> Result<Address, RecoveryError>
    where
        T: SignableTransaction<SeismicSignature>;

    /// Verifies the signature and returns the sender without EIP-2 low-s enforcement on ECDSA.
    ///
    /// Fails for an ML-DSA-65 signature on a transaction that cannot carry one, like
    /// [`Self::recover_signer`].
    fn recover_signer_unchecked(&self) -> Result<Address, RecoveryError>
    where
        T: SignableTransaction<SeismicSignature>;
}

impl<T> SeismicSignedTx<T> for SeismicSigned<T>
where
    T: RlpEcdsaEncodableTx + TxHashable<SeismicSignature>,
{
    fn into_parts(self) -> (T, SeismicSignature, B256) {
        let hash = *self.hash();
        let signature = self.signature().clone();
        (self.strip_signature(), signature, hash)
    }

    fn eip2718_encoded_length(&self) -> usize {
        encoded_len_with_type(self.tx(), self.signature(), self.tx().ty())
    }

    fn eip2718_encode(&self, out: &mut dyn BufMut) {
        encode_with_type(self.tx(), self.signature(), self.tx().ty(), out)
    }

    fn rlp_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self>
    where
        T: RlpEcdsaDecodableTx + Transaction,
    {
        let header = Header::decode(buf)?;
        if !header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }

        let remaining = buf.len();
        let tx = T::rlp_decode_fields(buf)?;
        let ty = tx.ty();
        let allow_pq = matches!(ty, 1 | 2 | SEISMIC_TX_TYPE_ID);
        let signature = SeismicSignature::rlp_decode_typed(buf, allow_pq)?;

        if signature.is_pq() &&
            ty == SEISMIC_TX_TYPE_ID &&
            tx.authorization_list().is_some_and(|list| !list.is_empty())
        {
            return Err(alloy_rlp::Error::Custom(
                "post-quantum seismic transaction cannot carry an authorization list",
            ));
        }

        if buf.len() + header.payload_length != remaining {
            return Err(alloy_rlp::Error::ListLengthMismatch {
                expected: header.payload_length,
                got: remaining - buf.len(),
            });
        }

        Ok(Self::new_unhashed(tx, signature))
    }

    fn recover_signer(&self) -> Result<Address, RecoveryError>
    where
        T: SignableTransaction<SeismicSignature>,
    {
        if self.signature().is_pq() && !pq_signature_allowed(self.tx()) {
            return Err(RecoveryError::new());
        }
        self.signature().recover_signer(&self.signature_hash())
    }

    fn recover_signer_unchecked(&self) -> Result<Address, RecoveryError>
    where
        T: SignableTransaction<SeismicSignature>,
    {
        if self.signature().is_pq() && !pq_signature_allowed(self.tx()) {
            return Err(RecoveryError::new());
        }
        self.signature().recover_signer_unchecked(&self.signature_hash())
    }
}

/// Lets a transaction type be signed with a [`SeismicSignature`]. What is
/// signed is unchanged: everything defers to the type's own
/// `SignableTransaction<Signature>` impl.
macro_rules! impl_seismic_signable {
    ($ty:ty $(, $g:ident)?) => {
        impl$(<$g>)? alloy_consensus::transaction::TxHashable<$crate::SeismicSignature> for $ty
        where
            Self: alloy_consensus::transaction::RlpEcdsaEncodableTx,
        {
            fn tx_hash_with_type(
                &self,
                signature: &$crate::SeismicSignature,
                ty: u8,
            ) -> alloy_primitives::TxHash {
                $crate::transaction::pq_signed::seismic_tx_hash(self, signature, ty)
            }
        }

        impl$(<$g>)? alloy_consensus::SignableTransaction<$crate::SeismicSignature> for $ty
        where
            Self: alloy_consensus::SignableTransaction<alloy_primitives::Signature>,
        {
            fn set_chain_id(&mut self, chain_id: alloy_primitives::ChainId) {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::set_chain_id(
                    self, chain_id,
                )
            }

            fn encode_for_signing(&self, out: &mut dyn alloy_rlp::BufMut) {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::encode_for_signing(
                    self, out,
                )
            }

            fn payload_len_for_signature(&self) -> usize {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::payload_len_for_signature(
                    self,
                )
            }

            fn signature_hash(&self) -> alloy_primitives::B256 {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::signature_hash(
                    self,
                )
            }
        }
    };
}

impl_seismic_signable!(TxLegacy);
impl_seismic_signable!(TxEip2930);
impl_seismic_signable!(TxEip1559);
impl_seismic_signable!(TxEip4844);
impl_seismic_signable!(TxEip4844Variant<T>, T);
impl_seismic_signable!(TxEip4844WithSidecar<T>, T);
impl_seismic_signable!(TxEip7702);
impl_seismic_signable!(TxSeismic);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SeismicTypedTransaction;
    use alloy_consensus::{BlobTransactionSidecar, Typed2718};
    use alloy_eips::{
        eip4844::{Blob, Bytes48},
        eip7702::{Authorization, SignedAuthorization},
    };
    use alloy_primitives::hex;
    use k256::ecdsa::SigningKey;

    fn pq_signing_key() -> MlDsa65SigningKey {
        MlDsa65::signing_key_from_seed(&[1u8; 32])
    }

    fn ecdsa_signing_key() -> SigningKey {
        let key_bytes = hex!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
        SigningKey::from_bytes(&key_bytes.into()).unwrap()
    }

    fn ecdsa_address() -> Address {
        Address::from_public_key(ecdsa_signing_key().verifying_key())
    }

    fn ecdsa_sign(prehash: &B256) -> Signature {
        let (sig, rec_id) =
            ecdsa_signing_key().sign_prehash_recoverable(prehash.as_slice()).unwrap();
        Signature::new(
            U256::from_be_slice(sig.r().to_bytes().as_ref()),
            U256::from_be_slice(sig.s().to_bytes().as_ref()),
            rec_id.is_y_odd(),
        )
    }

    fn sample_eip1559() -> TxEip1559 {
        TxEip1559 { chain_id: 5124, nonce: 7, gas_limit: 21_000, ..Default::default() }
    }

    fn sample_eip2930() -> TxEip2930 {
        TxEip2930 { chain_id: 5124, nonce: 3, gas_limit: 21_000, ..Default::default() }
    }

    fn sample_seismic() -> TxSeismic {
        TxSeismic {
            chain_id: 5124,
            nonce: 1,
            gas_price: 10,
            gas_limit: 120_000,
            ..Default::default()
        }
    }

    #[test]
    fn ml_dsa65_encode_decode_recover_roundtrip() {
        let tx = sample_eip1559();
        let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&tx);
        let sig = SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &prehash);
        assert!(sig.is_pq());
        assert!(!sig.is_ecdsa());
        assert_eq!(sig.intrinsic_gas(), ML_DSA_65_SIGNATURE_GAS);
        assert_eq!(ML_DSA_65_SIGNATURE_GAS, 84_176);

        let signed: SeismicSigned<TxEip1559> = tx.into_signed(sig);
        let mut buf = Vec::new();
        signed.eip2718_encode(&mut buf);
        assert_eq!(buf.len(), signed.eip2718_encoded_length());
        assert_eq!(buf[0], 2);
        assert_eq!(*signed.hash(), keccak256(&buf));

        let decoded = SeismicSigned::<TxEip1559>::rlp_decode(&mut &buf[1..]).unwrap();
        assert_eq!(decoded, signed);
        assert_eq!(decoded.hash(), signed.hash());

        let expected = address_from_public_key(&MlDsa65::public_key(&pq_signing_key()));
        assert_eq!(decoded.recover_signer().unwrap(), expected);
    }

    #[test]
    fn ecdsa_encode_decode_matches_standard_ethereum_wire_and_hash() {
        let tx = sample_eip1559();
        let prehash = SignableTransaction::<Signature>::signature_hash(&tx);
        let raw_sig = ecdsa_sign(&prehash);
        let std_signed = SignableTransaction::<Signature>::into_signed(tx.clone(), raw_sig);

        let seismic_sig = SeismicSignature::from(raw_sig);
        assert!(seismic_sig.is_ecdsa());
        assert!(!seismic_sig.is_pq());
        assert_eq!(seismic_sig.intrinsic_gas(), 0);

        let seismic_signed =
            SignableTransaction::<SeismicSignature>::into_signed(tx.clone(), seismic_sig);
        assert_eq!(seismic_signed.hash(), std_signed.hash());

        let mut std_buf = Vec::new();
        tx.eip2718_encode(&raw_sig, &mut std_buf);
        let mut seismic_buf = Vec::new();
        seismic_signed.eip2718_encode(&mut seismic_buf);
        assert_eq!(seismic_buf, std_buf);
        assert_eq!(seismic_buf.len(), seismic_signed.eip2718_encoded_length());

        let decoded = SeismicSigned::<TxEip1559>::rlp_decode(&mut &seismic_buf[1..]).unwrap();
        assert_eq!(decoded, seismic_signed);
        assert_eq!(decoded.recover_signer().unwrap(), ecdsa_address());
    }

    #[test]
    fn legacy_ecdsa_tx_hash_matches_standard_ethereum() {
        let tx = TxLegacy {
            chain_id: Some(5124),
            nonce: 5,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            ..Default::default()
        };
        let prehash = SignableTransaction::<Signature>::signature_hash(&tx);
        let raw_sig = ecdsa_sign(&prehash);
        let std_signed = SignableTransaction::<Signature>::into_signed(tx.clone(), raw_sig);
        let seismic_signed = SignableTransaction::<SeismicSignature>::into_signed(
            tx.clone(),
            SeismicSignature::Ecdsa(raw_sig),
        );
        assert_eq!(seismic_signed.hash(), std_signed.hash());
    }

    /// The ECDSA branch must use each type's own encoding: a legacy transaction held in
    /// [`SeismicTypedTransaction`] encodes `v` as 27/28/EIP-155, not as a bare parity bit.
    #[test]
    fn legacy_ecdsa_via_typed_enum_matches_standard_ethereum_wire_and_hash() {
        let tx = TxLegacy {
            chain_id: Some(5124),
            nonce: 5,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            ..Default::default()
        };
        let raw_sig = ecdsa_sign(&SignableTransaction::<Signature>::signature_hash(&tx));
        let std_signed = SignableTransaction::<Signature>::into_signed(tx.clone(), raw_sig);
        let mut std_buf = Vec::new();
        std_signed.eip2718_encode(&mut std_buf);
        assert_eq!(*std_signed.hash(), keccak256(&std_buf));

        let sig = SeismicSignature::Ecdsa(raw_sig);
        let typed = SeismicTypedTransaction::Legacy(tx);
        let mut buf = Vec::new();
        seismic_eip2718_encode(&typed, &sig, &mut buf);
        assert_eq!(buf, std_buf);
        assert_eq!(seismic_eip2718_encoded_length(&typed, &sig), std_buf.len());
        assert_eq!(seismic_tx_hash(&typed, &sig, typed.ty()), keccak256(&buf));
        assert_eq!(seismic_tx_hash(&typed, &sig, typed.ty()), *std_signed.hash());
        assert_eq!(typed.eip2718_encoded_length(&raw_sig), std_buf.len());
        assert_eq!(typed.network_encoded_length(&raw_sig), std_buf.len());

        let decoded = TxLegacy::rlp_decode_signed(&mut buf.as_slice()).unwrap();
        assert_eq!(decoded, std_signed);
    }

    #[test]
    fn typed_ecdsa_via_typed_enum_matches_standard_ethereum_wire_and_hash() {
        let txs = [
            SeismicTypedTransaction::Eip2930(sample_eip2930()),
            SeismicTypedTransaction::Eip1559(sample_eip1559()),
            SeismicTypedTransaction::Eip4844(TxEip4844 { chain_id: 5124, ..Default::default() }),
            SeismicTypedTransaction::Eip7702(TxEip7702 { chain_id: 5124, ..Default::default() }),
            SeismicTypedTransaction::Seismic(sample_seismic()),
        ];
        for typed in txs {
            let raw_sig = ecdsa_sign(&typed.signature_hash());
            let sig = SeismicSignature::Ecdsa(raw_sig);

            // What alloy writes for the bare transaction type.
            let mut std_buf = Vec::new();
            match &typed {
                SeismicTypedTransaction::Legacy(tx) => tx.eip2718_encode(&raw_sig, &mut std_buf),
                SeismicTypedTransaction::Eip2930(tx) => tx.eip2718_encode(&raw_sig, &mut std_buf),
                SeismicTypedTransaction::Eip1559(tx) => tx.eip2718_encode(&raw_sig, &mut std_buf),
                SeismicTypedTransaction::Eip4844(tx) => tx.eip2718_encode(&raw_sig, &mut std_buf),
                SeismicTypedTransaction::Eip7702(tx) => tx.eip2718_encode(&raw_sig, &mut std_buf),
                SeismicTypedTransaction::Seismic(tx) => tx.eip2718_encode(&raw_sig, &mut std_buf),
            }
            assert_eq!(std_buf[0], typed.ty());

            let mut buf = Vec::new();
            seismic_eip2718_encode(&typed, &sig, &mut buf);
            assert_eq!(buf, std_buf);
            assert_eq!(seismic_eip2718_encoded_length(&typed, &sig), std_buf.len());
            assert_eq!(seismic_tx_hash(&typed, &sig, typed.ty()), keccak256(&std_buf));
        }
    }

    /// The hash of a blob transaction never covers its sidecar.
    #[test]
    fn eip4844_with_sidecar_ecdsa_hash_excludes_sidecar() {
        let tx = TxEip4844 { chain_id: 5124, nonce: 4, gas_limit: 21_000, ..Default::default() };
        let raw_sig = ecdsa_sign(&SignableTransaction::<Signature>::signature_hash(&tx));
        let std_hash = *SignableTransaction::<Signature>::into_signed(tx.clone(), raw_sig).hash();

        let sidecar = BlobTransactionSidecar::new(
            vec![Blob::repeat_byte(1)],
            vec![Bytes48::repeat_byte(2)],
            vec![Bytes48::repeat_byte(3)],
        );
        let with_sidecar = TxEip4844WithSidecar::from_tx_and_sidecar(tx, sidecar);
        let sig = SeismicSignature::Ecdsa(raw_sig);
        assert_eq!(seismic_tx_hash(&with_sidecar, &sig, with_sidecar.ty()), std_hash);

        // The same through the signed wrappers of both blob transaction forms.
        let variant = TxEip4844Variant::TxEip4844WithSidecar(with_sidecar.clone());
        let signed =
            SignableTransaction::<SeismicSignature>::into_signed(with_sidecar, sig.clone());
        assert_eq!(*signed.hash(), std_hash);
        let signed = SignableTransaction::<SeismicSignature>::into_signed(variant, sig);
        assert_eq!(*signed.hash(), std_hash);
        assert_eq!(signed.recover_signer().unwrap(), ecdsa_address());
    }

    /// Recovery must not return a sender for an ML-DSA-65 signature on a transaction that cannot
    /// carry one, however the signed transaction was built (`into_signed`, JSON, ...).
    #[test]
    fn recover_signer_rejects_pq_on_unsupported_type_or_auth_list() {
        fn pq_signed<T: SignableTransaction<SeismicSignature>>(tx: T) -> SeismicSigned<T> {
            let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&tx);
            tx.into_signed(SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &prehash))
        }
        fn assert_rejected<T: SeismicSignable>(signed: &SeismicSigned<T>) {
            assert!(signed.recover_signer().is_err());
            assert!(signed.recover_signer_unchecked().is_err());
        }

        assert_rejected(&pq_signed(TxLegacy { chain_id: Some(5124), ..Default::default() }));
        assert_rejected(&pq_signed(TxEip4844 { chain_id: 5124, ..Default::default() }));
        assert_rejected(&pq_signed(TxEip7702 { chain_id: 5124, ..Default::default() }));

        let mut with_auth = sample_seismic();
        let auth = Authorization {
            chain_id: U256::from(5124),
            address: Address::repeat_byte(0x11),
            nonce: 0,
        };
        with_auth.authorization_list.push(SignedAuthorization::new_unchecked(
            auth,
            0,
            U256::from(1),
            U256::from(1),
        ));
        assert_rejected(&pq_signed(with_auth.clone()));

        // The supported shapes still recover: ML-DSA-65 without an authorization list, and
        // ECDSA with one.
        let pq_address = address_from_public_key(&MlDsa65::public_key(&pq_signing_key()));
        let pq_ok = pq_signed(sample_seismic());
        assert_eq!(pq_ok.recover_signer().unwrap(), pq_address);
        assert_eq!(pq_ok.recover_signer_unchecked().unwrap(), pq_address);
        assert_eq!(pq_signed(sample_eip2930()).recover_signer().unwrap(), pq_address);

        let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&with_auth);
        let ecdsa_ok = SignableTransaction::<SeismicSignature>::into_signed(
            with_auth,
            SeismicSignature::Ecdsa(ecdsa_sign(&prehash)),
        );
        assert_eq!(ecdsa_ok.recover_signer().unwrap(), ecdsa_address());
        assert_eq!(ecdsa_ok.recover_signer_unchecked().unwrap(), ecdsa_address());
    }

    #[test]
    fn default_signature_is_dummy_ecdsa_with_zero_gas() {
        let sig = SeismicSignature::default();
        assert!(sig.is_ecdsa());
        assert_eq!(sig.intrinsic_gas(), 0);
        assert!(sig.has_valid_lengths());

        let pq_dummy = SeismicSignature::dummy_ml_dsa65();
        assert!(pq_dummy.is_pq());
        assert_eq!(pq_dummy.intrinsic_gas(), ML_DSA_65_SIGNATURE_GAS);
        assert!(!pq_dummy.has_valid_lengths());
    }

    #[test]
    fn rlp_decode_rejects_unknown_scheme_id() {
        let tx = sample_eip1559();
        let pq = PqSignature::sign(
            &pq_signing_key(),
            &SignableTransaction::<SeismicSignature>::signature_hash(&tx),
        );
        let inner_len = 0x02u8.length() + pq.rlp_len();
        let tail_len = Header { list: true, payload_length: inner_len }.length_with_payload();
        let mut buf = Vec::new();
        Header { list: true, payload_length: tx.rlp_encoded_fields_length() + tail_len }
            .encode(&mut buf);
        tx.rlp_encode_fields(&mut buf);
        Header { list: true, payload_length: inner_len }.encode(&mut buf);
        0x02u8.encode(&mut buf);
        pq.rlp_encode(&mut buf);

        assert!(SeismicSigned::<TxEip1559>::rlp_decode(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn rlp_decode_rejects_pq_on_legacy_4844_7702() {
        let pq = PqSignature::sign(&pq_signing_key(), &B256::ZERO);
        let sig = SeismicSignature::MlDsa65(pq);
        let mut sig_buf = Vec::new();
        sig.rlp_encode_typed(&mut sig_buf);

        // allow_pq = false must reject the list tail immediately
        assert!(SeismicSignature::rlp_decode_typed(&mut sig_buf.as_slice(), false).is_err());

        // TxEip7702 with PQ signature tail must be rejected by SeismicSigned::rlp_decode
        let tx7702 = TxEip7702 { chain_id: 5124, ..Default::default() };
        let mut buf = Vec::new();
        encode_with_type(&tx7702, &sig, tx7702.ty(), &mut buf);
        assert!(SeismicSigned::<TxEip7702>::rlp_decode(&mut &buf[1..]).is_err());

        // TxEip4844 with PQ signature tail must be rejected by SeismicSigned::rlp_decode
        let tx4844 = TxEip4844 { chain_id: 5124, ..Default::default() };
        let mut buf = Vec::new();
        encode_with_type(&tx4844, &sig, tx4844.ty(), &mut buf);
        assert!(SeismicSigned::<TxEip4844>::rlp_decode(&mut &buf[1..]).is_err());
    }

    #[test]
    fn rlp_decode_rejects_non_empty_auth_list_on_pq_seismic() {
        let mut tx = sample_seismic();
        let auth = Authorization {
            chain_id: U256::from(5124),
            address: Address::repeat_byte(0x11),
            nonce: 0,
        };
        let signed_auth = SignedAuthorization::new_unchecked(auth, 0, U256::from(1), U256::from(1));
        tx.authorization_list.push(signed_auth);

        let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&tx);
        let pq_sig = SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &prehash);
        let mut buf = Vec::new();
        seismic_eip2718_encode(&tx, &pq_sig, &mut buf);
        assert!(SeismicSigned::<TxSeismic>::rlp_decode(&mut &buf[1..]).is_err());

        // Same TxSeismic with non-empty auth list IS allowed when signed with ECDSA
        let ecdsa_sig = SeismicSignature::Ecdsa(ecdsa_sign(&prehash));
        let mut ecdsa_buf = Vec::new();
        seismic_eip2718_encode(&tx, &ecdsa_sig, &mut ecdsa_buf);
        let decoded = SeismicSigned::<TxSeismic>::rlp_decode(&mut &ecdsa_buf[1..]).unwrap();
        assert_eq!(decoded.tx().authorization_list.len(), 1);
        assert_eq!(decoded.recover_signer().unwrap(), ecdsa_address());
    }

    #[test]
    fn rlp_decode_rejects_wrong_lengths_trailing_and_truncated_bytes() {
        let tx = sample_eip2930();
        let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&tx);
        let pq = PqSignature::sign(&pq_signing_key(), &prehash);

        let encode_raw = |pq_sig: &PqSignature| {
            let sig = SeismicSignature::MlDsa65(pq_sig.clone());
            let mut buf = Vec::new();
            encode_with_type(&tx, &sig, LEGACY_TX_TYPE_ID, &mut buf);
            buf
        };
        assert!(SeismicSigned::<TxEip2930>::rlp_decode(&mut encode_raw(&pq).as_slice()).is_ok());

        // Short public key
        let short_pk = PqSignature::new(pq.public_key().slice(1..), pq.signature().clone());
        assert!(
            SeismicSigned::<TxEip2930>::rlp_decode(&mut encode_raw(&short_pk).as_slice()).is_err()
        );

        // Short signature
        let short_sig = PqSignature::new(pq.public_key().clone(), pq.signature().slice(1..));
        assert!(
            SeismicSigned::<TxEip2930>::rlp_decode(&mut encode_raw(&short_sig).as_slice()).is_err()
        );

        // Empty default PQ signature
        assert!(SeismicSigned::<TxEip2930>::rlp_decode(
            &mut encode_raw(&PqSignature::default()).as_slice()
        )
        .is_err());

        // Truncated signature list
        let mut full = Vec::new();
        SeismicSignature::MlDsa65(pq.clone()).rlp_encode_typed(&mut full);
        assert!(SeismicSignature::rlp_decode_typed(&mut &full[..full.len() - 1], true).is_err());

        // Trailing item inside inner [scheme_id, pk, sig, extra] list
        let extra = 0x42u8;
        let inner_len = ML_DSA_65_SCHEME_ID.length() + pq.rlp_len() + extra.length();
        let mut with_trailing = Vec::new();
        Header { list: true, payload_length: inner_len }.encode(&mut with_trailing);
        ML_DSA_65_SCHEME_ID.encode(&mut with_trailing);
        pq.rlp_encode(&mut with_trailing);
        extra.encode(&mut with_trailing);
        assert!(SeismicSignature::rlp_decode_typed(&mut with_trailing.as_slice(), true).is_err());
    }

    #[test]
    fn pq_verification_fails_on_wrong_tx_or_swapped_key() {
        let tx = sample_eip1559();
        let prehash = SignableTransaction::<SeismicSignature>::signature_hash(&tx);
        let sig = SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &prehash);

        let other = TxEip1559 { nonce: 99, ..tx.clone() };
        assert!(SignableTransaction::<SeismicSignature>::into_signed(other, sig.clone())
            .recover_signer()
            .is_err());

        let other_key = MlDsa65::signing_key_from_seed(&[2u8; 32]);
        let forged = SeismicSignature::MlDsa65(PqSignature::new(
            MlDsa65::public_key(&other_key).into(),
            sig.as_ml_dsa65().unwrap().signature().clone(),
        ));
        assert!(SignableTransaction::<SeismicSignature>::into_signed(tx, forged)
            .recover_signer()
            .is_err());
    }

    #[test]
    fn supports_signature_enforces_admissibility_rules() {
        let pq_sig = SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &B256::ZERO);
        let ecdsa_sig = SeismicSignature::Ecdsa(ecdsa_sign(&B256::ZERO));

        // Seismic tx without auth list: supports both ECDSA and ML-DSA-65
        let tx = sample_seismic();
        assert!(supports_signature(&tx, &pq_sig));
        assert!(supports_signature(&tx, &ecdsa_sig));

        // Seismic tx with bad encapsulated_key length: neither is supported
        let mut bad_kem = sample_seismic();
        bad_kem.seismic_elements.encapsulated_key = Bytes::from_static(&[1, 2, 3]);
        assert!(!supports_signature(&bad_kem, &pq_sig));
        assert!(!supports_signature(&bad_kem, &ecdsa_sig));

        // Seismic tx with auth list: ECDSA supported, ML-DSA-65 rejected
        let mut with_auth = sample_seismic();
        let auth = Authorization {
            chain_id: U256::from(5124),
            address: Address::repeat_byte(0x22),
            nonce: 0,
        };
        with_auth.authorization_list.push(SignedAuthorization::new_unchecked(
            auth,
            0,
            U256::from(1),
            U256::from(1),
        ));
        assert!(supports_signature(&with_auth, &ecdsa_sig));
        assert!(!supports_signature(&with_auth, &pq_sig));

        // Invalid PQ signature length rejected
        assert!(!supports_signature(&tx, &SeismicSignature::dummy_ml_dsa65()));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_json_roundtrip_and_scheme_validation() {
        // ECDSA JSON matches alloy Signature exactly
        let raw_sig = ecdsa_sign(&B256::ZERO);
        let ecdsa_sig = SeismicSignature::Ecdsa(raw_sig);
        let ecdsa_json = serde_json::to_value(&ecdsa_sig).unwrap();
        let raw_json = serde_json::to_value(raw_sig).unwrap();
        assert_eq!(ecdsa_json, raw_json);
        assert_eq!(serde_json::from_value::<SeismicSignature>(ecdsa_json).unwrap(), ecdsa_sig);

        // ML-DSA-65 JSON emits Ethereum-compat zero sentinels + signatureScheme, pqPublicKey,
        // pqSignature (and no bare `signature` key, which ethers v6 would parse as ECDSA)
        let pq_sig = SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &B256::ZERO);
        let pq_json = serde_json::to_value(&pq_sig).unwrap();
        assert_eq!(pq_json["r"], "0x0");
        assert_eq!(pq_json["s"], "0x0");
        assert_eq!(pq_json["v"], "0x0");
        assert_eq!(pq_json["yParity"], "0x0");
        assert_eq!(pq_json["signatureScheme"], ML_DSA_65_SCHEME_NAME);
        let pq = pq_sig.as_ml_dsa65().unwrap();
        assert_eq!(
            pq_json,
            serde_json::json!({
                "r": "0x0",
                "s": "0x0",
                "v": "0x0",
                "yParity": "0x0",
                "signatureScheme": ML_DSA_65_SCHEME_NAME,
                "pqPublicKey": pq.public_key(),
                "pqSignature": pq.signature(),
            })
        );
        assert_eq!(serde_json::from_value::<SeismicSignature>(pq_json.clone()).unwrap(), pq_sig);

        // The pre-rename keys (`publicKey`, `signature`) are not accepted: no alias.
        let mut old_keys = pq_json.clone();
        let object = old_keys.as_object_mut().unwrap();
        let public_key = object.remove("pqPublicKey").unwrap();
        let signature = object.remove("pqSignature").unwrap();
        object.insert("publicKey".to_string(), public_key);
        object.insert("signature".to_string(), signature);
        assert!(serde_json::from_value::<SeismicSignature>(old_keys.clone()).is_err());
        // Without `signatureScheme` the old keys are plain unknown fields: what is left is the
        // redacted zero-sentinel shape, never an ML-DSA-65 signature.
        old_keys.as_object_mut().unwrap().remove("signatureScheme");
        assert_eq!(
            serde_json::from_value::<SeismicSignature>(old_keys.clone()).unwrap(),
            SeismicSignature::dummy_ecdsa()
        );
        // ...and without the sentinels nothing is left to parse.
        for sentinel in ["r", "s", "v", "yParity"] {
            old_keys.as_object_mut().unwrap().remove(sentinel);
        }
        assert!(serde_json::from_value::<SeismicSignature>(old_keys).is_err());

        // Redacted ML-DSA-65 (eth-compat default) emits ONLY the zero sentinels
        let redacted = pq_sig.redacted_for_eth_compat();
        assert!(redacted.is_pq());
        let redacted_json = serde_json::to_value(&redacted).unwrap();
        assert_eq!(
            redacted_json,
            serde_json::json!({ "r": "0x0", "s": "0x0", "v": "0x0", "yParity": "0x0" })
        );
        // ECDSA redacted_for_eth_compat is a no-op
        assert_eq!(ecdsa_sig.redacted_for_eth_compat(), ecdsa_sig);
        // Redacted JSON deserializes cleanly as standard ECDSA zero sentinel
        let redacted_de: SeismicSignature = serde_json::from_value(redacted_json).unwrap();
        assert_eq!(redacted_de, SeismicSignature::dummy_ecdsa());

        // Deserializing without optional signatureScheme (and without sentinels) succeeds
        let mut without_scheme = pq_json.clone();
        without_scheme.as_object_mut().unwrap().remove("signatureScheme");
        without_scheme.as_object_mut().unwrap().remove("r");
        without_scheme.as_object_mut().unwrap().remove("s");
        without_scheme.as_object_mut().unwrap().remove("v");
        without_scheme.as_object_mut().unwrap().remove("yParity");
        assert_eq!(serde_json::from_value::<SeismicSignature>(without_scheme).unwrap(), pq_sig);

        // Unknown signatureScheme is rejected
        let mut bad_scheme = pq_json;
        bad_scheme["signatureScheme"] = serde_json::Value::String("dilithium2".to_string());
        assert!(serde_json::from_value::<SeismicSignature>(bad_scheme).is_err());

        // Flattened inside SeismicSigned<TxEip1559> works for both ECDSA and ML-DSA-65
        let tx = sample_eip1559();
        let signed_pq = SignableTransaction::<SeismicSignature>::into_signed(tx.clone(), pq_sig);
        let signed_pq_json = serde_json::to_string(&signed_pq).unwrap();
        let decoded_pq: SeismicSigned<TxEip1559> = serde_json::from_str(&signed_pq_json).unwrap();
        assert_eq!(decoded_pq, signed_pq);

        let signed_ecdsa =
            SignableTransaction::<SeismicSignature>::into_signed(tx, ecdsa_sig.clone());
        let signed_ecdsa_json = serde_json::to_string(&signed_ecdsa).unwrap();
        let decoded_ecdsa: SeismicSigned<TxEip1559> =
            serde_json::from_str(&signed_ecdsa_json).unwrap();
        assert_eq!(decoded_ecdsa, signed_ecdsa);

        // Non-human-readable (bincode) roundtrip for both variants
        let ecdsa_bin = bincode::serialize(&ecdsa_sig).unwrap();
        assert_eq!(bincode::deserialize::<SeismicSignature>(&ecdsa_bin).unwrap(), ecdsa_sig);
        let pq_sig_bin = SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &B256::ZERO);
        let pq_bin = bincode::serialize(&pq_sig_bin).unwrap();
        assert_eq!(bincode::deserialize::<SeismicSignature>(&pq_bin).unwrap(), pq_sig_bin);
        for field in ["pqPublicKey", "pqSignature"] {
            let mut mixed = serde_json::to_value(&ecdsa_sig).unwrap();
            mixed[field] = serde_json::json!("0x01");
            assert!(serde_json::from_value::<SeismicSignature>(mixed).is_err());
        }
        let bad = SeismicSignature::MlDsa65(PqSignature::new(
            Bytes::from_static(&[1]),
            Bytes::from_static(&[2]),
        ));
        assert!(
            bincode::deserialize::<SeismicSignature>(&bincode::serialize(&bad).unwrap()).is_err()
        );
        assert!(
            serde_json::from_value::<SeismicSignature>(serde_json::to_value(bad).unwrap()).is_err()
        );
    }
}
