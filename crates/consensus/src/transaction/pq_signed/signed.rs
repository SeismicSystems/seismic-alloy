use super::{pq_signature_allowed, SeismicSignature};
use crate::{TxSeismic, SEISMIC_TX_TYPE_ID};
use alloy_consensus::{
    crypto::RecoveryError,
    transaction::{RlpEcdsaDecodableTx, RlpEcdsaEncodableTx, TxHashable},
    SignableTransaction, Signed, Transaction, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant,
    TxEip4844WithSidecar, TxEip7702, TxLegacy,
};
use alloy_eips::eip2718::LEGACY_TX_TYPE_ID;
use alloy_primitives::{keccak256, Address, TxHash, B256};
use alloy_rlp::{BufMut, Header};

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

pub(super) fn encode_with_type<T: RlpEcdsaEncodableTx>(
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
