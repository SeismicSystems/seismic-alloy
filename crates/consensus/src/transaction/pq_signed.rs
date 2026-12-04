//! Post-quantum transaction signatures.
//!
//! A post-quantum signature cannot be turned back into a public key, so every
//! signed transaction carries the signer's public key next to the signature:
//!
//! ```text
//! type_byte ‖ rlp([tx fields…, public_key, signature])
//! ```
//!
//! The sender is `keccak256(public_key)[12..]`. Which scheme is in use, and how
//! long its keys and signatures are, is decided by
//! [`seismic_crypto::pq::TxSignatureScheme`] alone.

use alloy_consensus::{
    crypto::RecoveryError,
    transaction::{RlpEcdsaDecodableTx, RlpEcdsaEncodableTx, TxHashable},
    SignableTransaction, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant,
    TxEip4844WithSidecar, TxEip7702, TxLegacy,
};
use alloy_eips::eip2718::LEGACY_TX_TYPE_ID;
use alloy_primitives::{keccak256, Address, Bytes, TxHash, B256};
use alloy_rlp::{BufMut, Decodable, Encodable, Header};
use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme, TxSigningKey};

/// A transaction signature together with the public key that made it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct PqSignature {
    public_key: Bytes,
    signature: Bytes,
}

impl PqSignature {
    /// Public-key byte width in the active chain format.
    pub const PUBLIC_KEY_LEN: usize = TxSignatureScheme::PUBLIC_KEY_LEN;
    /// Signature byte width in the active chain format.
    pub const SIGNATURE_LEN: usize = TxSignatureScheme::SIGNATURE_LEN;

    /// Wraps an encoded public key and signature without checking them.
    pub const fn new(public_key: Bytes, signature: Bytes) -> Self {
        Self { public_key, signature }
    }

    /// Checks the raw wire widths before using the signature at a non-RLP boundary.
    pub fn has_valid_lengths(&self) -> bool {
        self.public_key.len() == TxSignatureScheme::PUBLIC_KEY_LEN &&
            self.signature.len() == TxSignatureScheme::SIGNATURE_LEN
    }

    /// Signs `prehash` with `signing_key`.
    pub fn sign(signing_key: &TxSigningKey, prehash: &B256) -> Self {
        Self {
            public_key: TxSignatureScheme::public_key(signing_key).into(),
            signature: TxSignatureScheme::sign(signing_key, prehash.as_slice()).into(),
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
        if TxSignatureScheme::verify(&self.public_key, prehash.as_slice(), &self.signature) {
            Ok(self.signer())
        } else {
            Err(RecoveryError::new())
        }
    }

    /// Length of the two RLP byte strings [`Self::rlp_encode`] writes.
    pub fn rlp_len(&self) -> usize {
        self.public_key.length() + self.signature.length()
    }

    /// Writes the public key and the signature as two RLP byte strings.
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
        if public_key.len() != TxSignatureScheme::PUBLIC_KEY_LEN {
            return Err(alloy_rlp::Error::Custom("invalid public key length"));
        }
        if signature.len() != TxSignatureScheme::SIGNATURE_LEN {
            return Err(alloy_rlp::Error::Custom("invalid signature length"));
        }
        Ok(Self { public_key, signature })
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for PqSignature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut public_key = vec![0u8; TxSignatureScheme::PUBLIC_KEY_LEN];
        let mut signature = vec![0u8; TxSignatureScheme::SIGNATURE_LEN];
        u.fill_buffer(&mut public_key)?;
        u.fill_buffer(&mut signature)?;
        Ok(Self::new(public_key.into(), signature.into()))
    }
}

/// Whether the transaction can carry a native signature on this chain.
pub fn supports_pq_signature(
    tx: &(impl alloy_consensus::Transaction + crate::InputDecryptionElements),
) -> bool {
    matches!(tx.ty(), 1 | 2) ||
        (tx.ty() == crate::SEISMIC_TX_TYPE_ID &&
            tx.authorization_list().is_none_or(|list| list.is_empty()) &&
            tx.get_decryption_elements().is_ok_and(|e| {
                e.encapsulated_key.len() == crate::TxSeismicElements::ENCAPSULATED_KEY_LEN
            }))
}

/// The account address controlled by `public_key`.
pub fn address_from_public_key(public_key: &[u8]) -> Address {
    Address::from_word(keccak256(public_key))
}

/// A transaction with a [`PqSignature`] and its hash.
pub type PqSigned<T> = Signed<T, PqSignature>;

/// A transaction type that can be signed with a [`PqSignature`].
pub trait PqSignable:
    RlpEcdsaEncodableTx + SignableTransaction<PqSignature> + TxHashable<PqSignature>
{
}

impl<T> PqSignable for T where
    T: RlpEcdsaEncodableTx + SignableTransaction<PqSignature> + TxHashable<PqSignature>
{
}

fn rlp_header<T: RlpEcdsaEncodableTx>(tx: &T, signature: &PqSignature) -> Header {
    Header { list: true, payload_length: tx.rlp_encoded_fields_length() + signature.rlp_len() }
}

fn encoded_len<T: RlpEcdsaEncodableTx>(tx: &T, signature: &PqSignature, ty: u8) -> usize {
    usize::from(ty != LEGACY_TX_TYPE_ID) + rlp_header(tx, signature).length_with_payload()
}

fn encode<T: RlpEcdsaEncodableTx>(tx: &T, signature: &PqSignature, ty: u8, out: &mut dyn BufMut) {
    if ty != LEGACY_TX_TYPE_ID {
        out.put_u8(ty);
    }
    rlp_header(tx, signature).encode(out);
    tx.rlp_encode_fields(out);
    signature.rlp_encode(out);
}

/// Length of [`pq_eip2718_encode`]'s output.
pub fn pq_eip2718_encoded_length<T: RlpEcdsaEncodableTx>(tx: &T, signature: &PqSignature) -> usize {
    encoded_len(tx, signature, tx.ty())
}

/// Writes the signed encoding of `tx`: `type_byte ‖ rlp([tx fields…, public_key, signature])`,
/// without the type byte for a legacy transaction. For callers that hold the transaction and its
/// signature separately; a [`PqSigned`] has [`PqSignedTx::eip2718_encode`].
pub fn pq_eip2718_encode<T: RlpEcdsaEncodableTx>(
    tx: &T,
    signature: &PqSignature,
    out: &mut dyn BufMut,
) {
    encode(tx, signature, tx.ty(), out)
}

/// Hash of the signed encoding. The body of every [`TxHashable<PqSignature>`] impl.
pub(crate) fn tx_hash<T: RlpEcdsaEncodableTx>(tx: &T, signature: &PqSignature, ty: u8) -> TxHash {
    let mut buf = Vec::with_capacity(encoded_len(tx, signature, ty));
    encode(tx, signature, ty, &mut buf);
    keccak256(buf)
}

/// The encoding, decoding and sender checks of a [`PqSigned`] transaction.
///
/// These mirror the inherent methods alloy gives `Signed<T, Signature>`.
pub trait PqSignedTx<T>: Sized {
    /// Splits into the transaction, its signature and its hash.
    fn into_parts(self) -> (T, PqSignature, B256);

    /// Length of [`Self::eip2718_encode`]'s output.
    fn eip2718_encoded_length(&self) -> usize;

    /// Writes `type_byte ‖ rlp([tx fields…, public_key, signature])`. Legacy
    /// transactions have no type byte.
    fn eip2718_encode(&self, out: &mut dyn BufMut);

    /// Reads `rlp([tx fields…, public_key, signature])`, the encoding without
    /// its type byte.
    fn rlp_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self>
    where
        T: RlpEcdsaDecodableTx;

    /// Verifies the signature and returns the sender.
    fn recover_signer(&self) -> Result<Address, RecoveryError>
    where
        T: SignableTransaction<PqSignature>;
}

impl<T> PqSignedTx<T> for PqSigned<T>
where
    T: RlpEcdsaEncodableTx + TxHashable<PqSignature>,
{
    fn into_parts(self) -> (T, PqSignature, B256) {
        let hash = *self.hash();
        let signature = self.signature().clone();
        (self.strip_signature(), signature, hash)
    }

    fn eip2718_encoded_length(&self) -> usize {
        encoded_len(self.tx(), self.signature(), self.tx().ty())
    }

    fn eip2718_encode(&self, out: &mut dyn BufMut) {
        encode(self.tx(), self.signature(), self.tx().ty(), out)
    }

    fn rlp_decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self>
    where
        T: RlpEcdsaDecodableTx,
    {
        let header = Header::decode(buf)?;
        if !header.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }

        let remaining = buf.len();
        let tx = T::rlp_decode_fields(buf)?;
        let signature = PqSignature::rlp_decode(buf)?;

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
        T: SignableTransaction<PqSignature>,
    {
        self.signature().recover_signer(&self.signature_hash())
    }
}

/// Lets an upstream transaction type be signed with a [`PqSignature`]. What is
/// signed is unchanged: everything defers to the type's own
/// `SignableTransaction<Signature>` impl.
macro_rules! impl_pq_signable {
    ($ty:ty $(, $g:ident)?) => {
        impl$(<$g>)? alloy_consensus::transaction::TxHashable<$crate::PqSignature> for $ty
        where
            Self: alloy_consensus::transaction::RlpEcdsaEncodableTx,
        {
            fn tx_hash_with_type(
                &self,
                signature: &$crate::PqSignature,
                ty: u8,
            ) -> alloy_primitives::TxHash {
                $crate::transaction::pq_signed::tx_hash(self, signature, ty)
            }
        }

        impl$(<$g>)? alloy_consensus::SignableTransaction<$crate::PqSignature> for $ty
        where
            Self: alloy_consensus::SignableTransaction<alloy_primitives::Signature>,
        {
            fn set_chain_id(&mut self, chain_id: alloy_primitives::ChainId) {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::set_chain_id(self, chain_id)
            }

            fn encode_for_signing(&self, out: &mut dyn alloy_rlp::BufMut) {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::encode_for_signing(self, out)
            }

            fn payload_len_for_signature(&self) -> usize {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::payload_len_for_signature(self)
            }

            fn signature_hash(&self) -> alloy_primitives::B256 {
                alloy_consensus::SignableTransaction::<alloy_primitives::Signature>::signature_hash(self)
            }
        }
    };
}

impl_pq_signable!(TxLegacy);
impl_pq_signable!(TxEip2930);
impl_pq_signable!(TxEip1559);
impl_pq_signable!(TxEip4844);
impl_pq_signable!(TxEip4844Variant<T>, T);
impl_pq_signable!(TxEip4844WithSidecar<T>, T);
impl_pq_signable!(TxEip7702);

#[cfg(test)]
mod tests {
    use super::*;

    fn signing_key() -> TxSigningKey {
        TxSignatureScheme::signing_key_from_seed(&[1u8; 32])
    }

    fn signed() -> PqSigned<TxEip1559> {
        let tx = TxEip1559 { chain_id: 5124, nonce: 7, gas_limit: 21_000, ..Default::default() };
        let prehash = SignableTransaction::<PqSignature>::signature_hash(&tx);
        let signature = PqSignature::sign(&signing_key(), &prehash);
        tx.into_signed(signature)
    }

    #[test]
    fn encode_decode_recover_roundtrip() {
        let signed = signed();
        let mut buf = Vec::new();
        signed.eip2718_encode(&mut buf);
        assert_eq!(buf.len(), signed.eip2718_encoded_length());
        assert_eq!(buf[0], 2);
        assert_eq!(*signed.hash(), keccak256(&buf));

        let decoded = PqSigned::<TxEip1559>::rlp_decode(&mut &buf[1..]).unwrap();
        assert_eq!(decoded, signed);
        assert_eq!(decoded.hash(), signed.hash());

        let expected = address_from_public_key(&TxSignatureScheme::public_key(&signing_key()));
        assert_eq!(decoded.recover_signer().unwrap(), expected);
    }

    #[test]
    fn a_signature_does_not_verify_for_another_transaction() {
        let (_, signature, _) = signed().into_parts();
        let other = TxEip1559 { chain_id: 5124, nonce: 8, ..Default::default() };
        assert!(other.into_signed(signature).recover_signer().is_err());
    }

    #[test]
    fn a_swapped_public_key_does_not_verify() {
        let (tx, signature, _) = signed().into_parts();
        let other_key = TxSignatureScheme::signing_key_from_seed(&[2u8; 32]);
        let forged = PqSignature::new(
            TxSignatureScheme::public_key(&other_key).into(),
            signature.signature().clone(),
        );
        assert!(tx.into_signed(forged).recover_signer().is_err());
    }

    #[test]
    fn decode_rejects_wrong_lengths_and_trailing_fields() {
        let (tx, signature, _) = signed().into_parts();
        let encoded = |signature: &PqSignature| {
            let mut buf = Vec::new();
            encode(&tx, signature, LEGACY_TX_TYPE_ID, &mut buf);
            buf
        };
        let decode = |buf: &[u8]| PqSigned::<TxEip1559>::rlp_decode(&mut &buf[..]);
        assert!(decode(&encoded(&signature)).is_ok());

        let short_key =
            PqSignature::new(signature.public_key().slice(1..), signature.signature().clone());
        assert!(decode(&encoded(&short_key)).is_err());

        let short_signature =
            PqSignature::new(signature.public_key().clone(), signature.signature().slice(1..));
        assert!(decode(&encoded(&short_signature)).is_err());

        assert!(decode(&encoded(&PqSignature::default())).is_err());
    }
}
