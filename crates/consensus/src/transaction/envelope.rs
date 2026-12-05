//! Transaction envelope types and utilities
use crate::{
    supports_signature, InputDecryptionElements, InputDecryptionElementsError, SeismicSignature,
    SeismicSigned, SeismicSignedTx, SeismicTxType, SeismicTypedTransaction, TxSeismic,
    TxSeismicElements, TxSeismicMetadata,
};
use alloy_consensus::{
    transaction::{RlpEcdsaDecodableTx, RlpEcdsaEncodableTx},
    SignableTransaction, Signed, Transaction, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant,
    TxEip7702, TxLegacy, Typed2718,
};
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718},
    eip2930::AccessList,
    eip7702::SignedAuthorization,
};
use alloy_primitives::{Address, Bytes, Signature, TxKind, B256, U256};
use alloy_rlp::{Buf, Decodable, Encodable};
use std::hash::{Hash, Hasher};

#[cfg(feature = "serde")]
use crate::transaction::{Decodable712, Eip712Result, TypedDataRequest};

/// The Ethereum [EIP-2718] Transaction Envelope, modified for OP Stack chains.
///
/// # Note:
///
/// This enum distinguishes between tagged and untagged legacy transactions, as
/// the in-protocol merkle tree may commit to EITHER 0-prefixed or raw.
/// Therefore we must ensure that encoding returns the precise byte-array that
/// was decoded, preserving the presence or absence of the `TransactionType`
/// flag.
///
/// [EIP-2718]: https://eips.ethereum.org/EIPS/eip-2718
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(bound(
        serialize = "Eip4844: serde::Serialize + Transaction + alloy_consensus::transaction::RlpEcdsaEncodableTx + Clone + SignableTransaction<Signature>",
        deserialize = "Eip4844: serde::de::DeserializeOwned + Transaction + alloy_consensus::transaction::RlpEcdsaEncodableTx + Clone + SignableTransaction<Signature>"
    ))
)]
#[cfg_attr(
    feature = "serde",
    serde(
        into = "serde_from::TaggedTxEnvelope<Eip4844>",
        try_from = "serde_from::EnvelopeJson<Eip4844>"
    )
)]
pub enum SeismicTxEnvelope<Eip4844 = TxEip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + SignableTransaction<Signature>,
{
    /// An untagged [`TxLegacy`] (ECDSA only).
    Legacy(Signed<TxLegacy>),
    /// A [`TxEip2930`] tagged with type 1 (ECDSA or ML-DSA-65).
    Eip2930(SeismicSigned<TxEip2930>),
    /// A [`TxEip1559`] tagged with type 2 (ECDSA or ML-DSA-65).
    Eip1559(SeismicSigned<TxEip1559>),
    /// A TxEip4844 tagged with type 3 (ECDSA only).
    /// An EIP-4844 transaction has two network representations:
    /// 1 - The transaction itself, which is a regular RLP-encoded transaction and used to retrieve
    /// historical transactions..
    ///
    /// 2 - The transaction with a sidecar, which is the form used to
    /// send transactions to the network.
    Eip4844(Signed<Eip4844>),
    /// A [`TxEip7702`] tagged with type 4 (ECDSA only).
    Eip7702(Signed<TxEip7702>),
    /// A [`TxSeismic`] tagged with type 0x4A (ECDSA or ML-DSA-65).
    Seismic(SeismicSigned<TxSeismic>),
}

/// The Seismic transaction envelope with concrete `TxEip4844Variant` type.
pub type TxEnvelope = SeismicTxEnvelope<TxEip4844Variant>;

impl From<Signed<TxLegacy>> for SeismicTxEnvelope {
    fn from(v: Signed<TxLegacy>) -> Self {
        Self::Legacy(v)
    }
}

impl From<SeismicSigned<TxEip2930>> for SeismicTxEnvelope {
    fn from(v: SeismicSigned<TxEip2930>) -> Self {
        Self::Eip2930(v)
    }
}

impl From<Signed<TxEip2930>> for SeismicTxEnvelope {
    fn from(v: Signed<TxEip2930>) -> Self {
        let (tx, sig, hash) = v.into_parts();
        Self::Eip2930(Signed::new_unchecked(tx, SeismicSignature::Ecdsa(sig), hash))
    }
}

impl From<SeismicSigned<TxEip1559>> for SeismicTxEnvelope {
    fn from(v: SeismicSigned<TxEip1559>) -> Self {
        Self::Eip1559(v)
    }
}

impl From<Signed<TxEip1559>> for SeismicTxEnvelope {
    fn from(v: Signed<TxEip1559>) -> Self {
        let (tx, sig, hash) = v.into_parts();
        Self::Eip1559(Signed::new_unchecked(tx, SeismicSignature::Ecdsa(sig), hash))
    }
}

impl<Eip4844> From<Signed<Eip4844>> for SeismicTxEnvelope<Eip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + SignableTransaction<Signature>,
{
    fn from(v: Signed<Eip4844>) -> Self {
        Self::Eip4844(v)
    }
}

impl From<Signed<TxEip7702>> for SeismicTxEnvelope {
    fn from(v: Signed<TxEip7702>) -> Self {
        Self::Eip7702(v)
    }
}

impl From<SeismicSigned<TxSeismic>> for SeismicTxEnvelope {
    fn from(v: SeismicSigned<TxSeismic>) -> Self {
        Self::Seismic(v)
    }
}

impl From<Signed<TxSeismic>> for SeismicTxEnvelope {
    fn from(v: Signed<TxSeismic>) -> Self {
        let (tx, sig, hash) = v.into_parts();
        Self::Seismic(Signed::new_unchecked(tx, SeismicSignature::Ecdsa(sig), hash))
    }
}

impl From<SeismicTxEnvelope> for SeismicSigned<SeismicTypedTransaction> {
    fn from(value: SeismicTxEnvelope) -> Self {
        match value {
            SeismicTxEnvelope::Legacy(tx) => {
                let (tx, sig, hash) = tx.into_parts();
                Signed::new_unchecked(tx.into(), SeismicSignature::Ecdsa(sig), hash)
            }
            SeismicTxEnvelope::Eip2930(tx_eip2930) => {
                let (tx, sig, hash) = SeismicSignedTx::into_parts(tx_eip2930);
                Signed::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Eip1559(tx_eip1559) => {
                let (tx, sig, hash) = SeismicSignedTx::into_parts(tx_eip1559);
                Signed::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Eip4844(tx_eip4844) => {
                let (tx, sig, hash) = tx_eip4844.into_parts();
                Signed::new_unchecked(tx.into(), SeismicSignature::Ecdsa(sig), hash)
            }
            SeismicTxEnvelope::Eip7702(tx_eip7702) => {
                let (tx, sig, hash) = tx_eip7702.into_parts();
                Signed::new_unchecked(tx.into(), SeismicSignature::Ecdsa(sig), hash)
            }
            SeismicTxEnvelope::Seismic(tx_seismic) => {
                let (tx, sig, hash) = SeismicSignedTx::into_parts(tx_seismic);
                Signed::new_unchecked(tx.into(), sig, hash)
            }
        }
    }
}

impl Hash for SeismicTxEnvelope {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.trie_hash().hash(state);
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a, Eip4844> arbitrary::Arbitrary<'a> for SeismicTxEnvelope<Eip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + SignableTransaction<Signature>
        + arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        match u.int_in_range(0..=5)? {
            0 => Ok(Self::Legacy(Signed::arbitrary(u)?)),
            1 => {
                let tx = TxEip2930::arbitrary(u)?;
                let sig = SeismicSignature::arbitrary(u)?;
                Ok(Self::Eip2930(SignableTransaction::<SeismicSignature>::into_signed(tx, sig)))
            }
            2 => {
                let tx = TxEip1559::arbitrary(u)?;
                let sig = SeismicSignature::arbitrary(u)?;
                Ok(Self::Eip1559(SignableTransaction::<SeismicSignature>::into_signed(tx, sig)))
            }
            3 => Ok(Self::Eip4844(Signed::arbitrary(u)?)),
            4 => Ok(Self::Eip7702(Signed::arbitrary(u)?)),
            _ => {
                let mut tx = TxSeismic::arbitrary(u)?;
                let sig = SeismicSignature::arbitrary(u)?;
                if sig.is_pq() {
                    tx.authorization_list.clear();
                }
                Ok(Self::Seismic(SignableTransaction::<SeismicSignature>::into_signed(tx, sig)))
            }
        }
    }
}

impl TryFrom<SeismicSigned<SeismicTypedTransaction>> for SeismicTxEnvelope {
    type Error = alloy_rlp::Error;

    fn try_from(value: SeismicSigned<SeismicTypedTransaction>) -> Result<Self, Self::Error> {
        let supported = supports_signature(value.tx(), value.signature());
        let (tx, sig, hash) = SeismicSignedTx::into_parts(value);
        let envelope = match tx {
            SeismicTypedTransaction::Legacy(tx_legacy) => match sig {
                SeismicSignature::Ecdsa(ecdsa) => {
                    Ok(Self::Legacy(Signed::new_unchecked(tx_legacy, ecdsa, hash)))
                }
                SeismicSignature::MlDsa65(_) => Err(alloy_rlp::Error::Custom(
                    "post-quantum signature not supported for legacy transactions",
                )),
            },
            SeismicTypedTransaction::Eip2930(tx_eip2930) => {
                Ok(Self::Eip2930(Signed::new_unchecked(tx_eip2930, sig, hash)))
            }
            SeismicTypedTransaction::Eip1559(tx_eip1559) => {
                Ok(Self::Eip1559(Signed::new_unchecked(tx_eip1559, sig, hash)))
            }
            SeismicTypedTransaction::Eip4844(tx_eip4844) => match sig {
                SeismicSignature::Ecdsa(ecdsa) => {
                    Ok(Self::Eip4844(Signed::new_unchecked(tx_eip4844, ecdsa, hash)))
                }
                SeismicSignature::MlDsa65(_) => Err(alloy_rlp::Error::Custom(
                    "post-quantum signature not supported for EIP-4844 transactions",
                )),
            },
            SeismicTypedTransaction::Eip7702(tx_eip7702) => match sig {
                SeismicSignature::Ecdsa(ecdsa) => {
                    Ok(Self::Eip7702(Signed::new_unchecked(tx_eip7702, ecdsa, hash)))
                }
                SeismicSignature::MlDsa65(_) => Err(alloy_rlp::Error::Custom(
                    "post-quantum signature not supported for EIP-7702 transactions",
                )),
            },
            SeismicTypedTransaction::Seismic(tx_seismic) => {
                if sig.is_pq() && !tx_seismic.authorization_list.is_empty() {
                    return Err(alloy_rlp::Error::Custom(
                        "post-quantum seismic transaction cannot carry an authorization list",
                    ));
                }
                Ok(Self::Seismic(Signed::new_unchecked(tx_seismic, sig, hash)))
            }
        }?;
        // The arms above name the type and shape violations. What is left is the widths: the
        // ML-DSA-65 public key and signature, and a seismic transaction's encapsulated key.
        if !supported {
            return Err(alloy_rlp::Error::Custom(
                "signature or encapsulated key has an invalid length for this transaction",
            ));
        }
        Ok(envelope)
    }
}

impl Typed2718 for SeismicTxEnvelope {
    fn ty(&self) -> u8 {
        match self {
            Self::Legacy(tx) => tx.tx().ty(),
            Self::Eip2930(tx) => tx.tx().ty(),
            Self::Eip1559(tx) => tx.tx().ty(),
            Self::Eip4844(tx) => tx.tx().ty(),
            Self::Eip7702(tx) => tx.tx().ty(),
            Self::Seismic(tx) => tx.tx().ty(),
        }
    }
}

impl Transaction for SeismicTxEnvelope {
    fn chain_id(&self) -> Option<u64> {
        match self {
            Self::Legacy(tx) => tx.tx().chain_id(),
            Self::Eip2930(tx) => tx.tx().chain_id(),
            Self::Eip1559(tx) => tx.tx().chain_id(),
            Self::Eip4844(tx) => tx.tx().chain_id(),
            Self::Eip7702(tx) => tx.tx().chain_id(),
            Self::Seismic(tx) => tx.tx().chain_id(),
        }
    }

    fn nonce(&self) -> u64 {
        match self {
            Self::Legacy(tx) => tx.tx().nonce(),
            Self::Eip2930(tx) => tx.tx().nonce(),
            Self::Eip1559(tx) => tx.tx().nonce(),
            Self::Eip4844(tx) => tx.tx().nonce(),
            Self::Eip7702(tx) => tx.tx().nonce(),
            Self::Seismic(tx) => tx.tx().nonce(),
        }
    }

    fn gas_limit(&self) -> u64 {
        match self {
            Self::Legacy(tx) => tx.tx().gas_limit(),
            Self::Eip2930(tx) => tx.tx().gas_limit(),
            Self::Eip1559(tx) => tx.tx().gas_limit(),
            Self::Eip4844(tx) => tx.tx().gas_limit(),
            Self::Eip7702(tx) => tx.tx().gas_limit(),
            Self::Seismic(tx) => tx.tx().gas_limit(),
        }
    }

    fn gas_price(&self) -> Option<u128> {
        match self {
            Self::Legacy(tx) => tx.tx().gas_price(),
            Self::Eip2930(tx) => tx.tx().gas_price(),
            Self::Eip1559(tx) => tx.tx().gas_price(),
            Self::Eip4844(tx) => tx.tx().gas_price(),
            Self::Eip7702(tx) => tx.tx().gas_price(),
            Self::Seismic(tx) => tx.tx().gas_price(),
        }
    }

    fn max_fee_per_gas(&self) -> u128 {
        match self {
            Self::Legacy(tx) => tx.tx().max_fee_per_gas(),
            Self::Eip2930(tx) => tx.tx().max_fee_per_gas(),
            Self::Eip1559(tx) => tx.tx().max_fee_per_gas(),
            Self::Eip4844(tx) => tx.tx().max_fee_per_gas(),
            Self::Eip7702(tx) => tx.tx().max_fee_per_gas(),
            Self::Seismic(tx) => tx.tx().max_fee_per_gas(),
        }
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        match self {
            Self::Legacy(tx) => tx.tx().max_priority_fee_per_gas(),
            Self::Eip2930(tx) => tx.tx().max_priority_fee_per_gas(),
            Self::Eip1559(tx) => tx.tx().max_priority_fee_per_gas(),
            Self::Eip4844(tx) => tx.tx().max_priority_fee_per_gas(),
            Self::Eip7702(tx) => tx.tx().max_priority_fee_per_gas(),
            Self::Seismic(tx) => tx.tx().max_priority_fee_per_gas(),
        }
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        match self {
            Self::Legacy(tx) => tx.tx().max_fee_per_blob_gas(),
            Self::Eip2930(tx) => tx.tx().max_fee_per_blob_gas(),
            Self::Eip1559(tx) => tx.tx().max_fee_per_blob_gas(),
            Self::Eip4844(tx) => tx.tx().max_fee_per_blob_gas(),
            Self::Eip7702(tx) => tx.tx().max_fee_per_blob_gas(),
            Self::Seismic(tx) => tx.tx().max_fee_per_blob_gas(),
        }
    }

    fn priority_fee_or_price(&self) -> u128 {
        match self {
            Self::Legacy(tx) => tx.tx().priority_fee_or_price(),
            Self::Eip2930(tx) => tx.tx().priority_fee_or_price(),
            Self::Eip1559(tx) => tx.tx().priority_fee_or_price(),
            Self::Eip4844(tx) => tx.tx().priority_fee_or_price(),
            Self::Eip7702(tx) => tx.tx().priority_fee_or_price(),
            Self::Seismic(tx) => tx.tx().priority_fee_or_price(),
        }
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        match self {
            Self::Legacy(tx) => tx.tx().effective_gas_price(base_fee),
            Self::Eip2930(tx) => tx.tx().effective_gas_price(base_fee),
            Self::Eip1559(tx) => tx.tx().effective_gas_price(base_fee),
            Self::Eip4844(tx) => tx.tx().effective_gas_price(base_fee),
            Self::Eip7702(tx) => tx.tx().effective_gas_price(base_fee),
            Self::Seismic(tx) => tx.tx().effective_gas_price(base_fee),
        }
    }

    fn is_dynamic_fee(&self) -> bool {
        match self {
            Self::Legacy(tx) => tx.tx().is_dynamic_fee(),
            Self::Eip2930(tx) => tx.tx().is_dynamic_fee(),
            Self::Eip1559(tx) => tx.tx().is_dynamic_fee(),
            Self::Eip4844(tx) => tx.tx().is_dynamic_fee(),
            Self::Eip7702(tx) => tx.tx().is_dynamic_fee(),
            Self::Seismic(tx) => tx.tx().is_dynamic_fee(),
        }
    }

    fn kind(&self) -> TxKind {
        match self {
            Self::Legacy(tx) => tx.tx().kind(),
            Self::Eip2930(tx) => tx.tx().kind(),
            Self::Eip1559(tx) => tx.tx().kind(),
            Self::Eip4844(tx) => tx.tx().kind(),
            Self::Eip7702(tx) => tx.tx().kind(),
            Self::Seismic(tx) => tx.tx().kind(),
        }
    }

    fn is_create(&self) -> bool {
        match self {
            Self::Legacy(tx) => tx.tx().is_create(),
            Self::Eip2930(tx) => tx.tx().is_create(),
            Self::Eip1559(tx) => tx.tx().is_create(),
            Self::Eip4844(tx) => tx.tx().is_create(),
            Self::Eip7702(tx) => tx.tx().is_create(),
            Self::Seismic(tx) => tx.tx().is_create(),
        }
    }

    fn to(&self) -> Option<Address> {
        match self {
            Self::Legacy(tx) => tx.tx().to(),
            Self::Eip2930(tx) => tx.tx().to(),
            Self::Eip1559(tx) => tx.tx().to(),
            Self::Eip4844(tx) => tx.tx().to(),
            Self::Eip7702(tx) => tx.tx().to(),
            Self::Seismic(tx) => tx.tx().to(),
        }
    }

    fn value(&self) -> U256 {
        match self {
            Self::Legacy(tx) => tx.tx().value(),
            Self::Eip2930(tx) => tx.tx().value(),
            Self::Eip1559(tx) => tx.tx().value(),
            Self::Eip4844(tx) => tx.tx().value(),
            Self::Eip7702(tx) => tx.tx().value(),
            Self::Seismic(tx) => tx.tx().value(),
        }
    }

    fn input(&self) -> &Bytes {
        match self {
            Self::Legacy(tx) => tx.tx().input(),
            Self::Eip2930(tx) => tx.tx().input(),
            Self::Eip1559(tx) => tx.tx().input(),
            Self::Eip4844(tx) => tx.tx().input(),
            Self::Eip7702(tx) => tx.tx().input(),
            Self::Seismic(tx) => tx.tx().input(),
        }
    }

    fn access_list(&self) -> Option<&AccessList> {
        match self {
            Self::Legacy(tx) => tx.tx().access_list(),
            Self::Eip2930(tx) => tx.tx().access_list(),
            Self::Eip1559(tx) => tx.tx().access_list(),
            Self::Eip4844(tx) => tx.tx().access_list(),
            Self::Eip7702(tx) => tx.tx().access_list(),
            Self::Seismic(tx) => tx.tx().access_list(),
        }
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        match self {
            Self::Legacy(tx) => tx.tx().blob_versioned_hashes(),
            Self::Eip2930(tx) => tx.tx().blob_versioned_hashes(),
            Self::Eip1559(tx) => tx.tx().blob_versioned_hashes(),
            Self::Eip4844(tx) => tx.tx().blob_versioned_hashes(),
            Self::Eip7702(tx) => tx.tx().blob_versioned_hashes(),
            Self::Seismic(tx) => tx.tx().blob_versioned_hashes(),
        }
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        match self {
            Self::Legacy(tx) => tx.tx().authorization_list(),
            Self::Eip2930(tx) => tx.tx().authorization_list(),
            Self::Eip1559(tx) => tx.tx().authorization_list(),
            Self::Eip4844(tx) => tx.tx().authorization_list(),
            Self::Eip7702(tx) => tx.tx().authorization_list(),
            Self::Seismic(tx) => tx.tx().authorization_list(),
        }
    }
}

impl InputDecryptionElements for SeismicTxEnvelope {
    fn get_decryption_elements(&self) -> Result<TxSeismicElements, InputDecryptionElementsError> {
        match self {
            Self::Legacy(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Legacy".to_string(),
            )),
            Self::Eip2930(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip2930".to_string(),
            )),
            Self::Eip1559(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip1559".to_string(),
            )),
            Self::Eip4844(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip4844".to_string(),
            )),
            Self::Eip7702(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip7702".to_string(),
            )),
            Self::Seismic(tx) => Ok(tx.tx().get_decryption_elements().unwrap()),
        }
    }

    fn get_input(&self) -> Result<Bytes, InputDecryptionElementsError> {
        Ok(self.input().clone())
    }

    fn set_input(&mut self, data: Bytes) -> Result<(), InputDecryptionElementsError> {
        match self {
            Self::Legacy(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Legacy".to_string(),
            )),
            Self::Eip2930(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip2930".to_string(),
            )),
            Self::Eip1559(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip1559".to_string(),
            )),
            Self::Eip4844(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip4844".to_string(),
            )),
            Self::Eip7702(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip7702".to_string(),
            )),
            Self::Seismic(tx) => tx.tx_mut().set_input(data),
        }
    }

    fn metadata(&self, sender: Address) -> Result<TxSeismicMetadata, InputDecryptionElementsError> {
        match self {
            Self::Legacy(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Legacy".to_string(),
            )),
            Self::Eip2930(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip2930".to_string(),
            )),
            Self::Eip1559(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip1559".to_string(),
            )),
            Self::Eip4844(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip4844".to_string(),
            )),
            Self::Eip7702(_) => Err(InputDecryptionElementsError::UnsupportedTxType(
                "SeismicTxEnvelope::Eip7702".to_string(),
            )),
            Self::Seismic(tx) => Ok(tx.tx().tx_metadata(sender)),
        }
    }
}

impl<Eip4844> SeismicTxEnvelope<Eip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + SignableTransaction<Signature>,
{
    /// Returns true if the transaction is a legacy transaction.
    #[inline]
    pub const fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy(_))
    }

    /// Returns true if the transaction is an EIP-2930 transaction.
    #[inline]
    pub const fn is_eip2930(&self) -> bool {
        matches!(self, Self::Eip2930(_))
    }

    /// Returns true if the transaction is an EIP-1559 transaction.
    #[inline]
    pub const fn is_eip1559(&self) -> bool {
        matches!(self, Self::Eip1559(_))
    }

    /// Returns true if the transaction is a deposit transaction.
    #[inline]
    pub const fn is_deposit(&self) -> bool {
        matches!(self, Self::Seismic(_))
    }

    /// Returns the [`TxLegacy`] variant if the transaction is a legacy transaction.
    pub const fn as_legacy(&self) -> Option<&Signed<TxLegacy>> {
        match self {
            Self::Legacy(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip2930`] variant if the transaction is an EIP-2930 transaction.
    pub const fn as_eip2930(&self) -> Option<&SeismicSigned<TxEip2930>> {
        match self {
            Self::Eip2930(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip1559`] variant if the transaction is an EIP-1559 transaction.
    pub const fn as_eip1559(&self) -> Option<&SeismicSigned<TxEip1559>> {
        match self {
            Self::Eip1559(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip4844`] variant if the transaction is an EIP-4844 transaction.
    pub const fn as_eip4844(&self) -> Option<&Signed<Eip4844>> {
        match self {
            Self::Eip4844(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip7702`] variant if the transaction is an EIP-7702 transaction.
    pub const fn as_eip7702(&self) -> Option<&Signed<TxEip7702>> {
        match self {
            Self::Eip7702(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxSeismic`] variant if the transaction is a Seismic transaction.
    pub const fn as_seismic(&self) -> Option<&SeismicSigned<TxSeismic>> {
        match self {
            Self::Seismic(tx) => Some(tx),
            _ => None,
        }
    }

    /// Calculate the signing hash for the transaction.
    pub fn signature_hash(&self) -> B256 {
        match self {
            Self::Legacy(tx) => tx.signature_hash(),
            Self::Eip2930(tx) => tx.signature_hash(),
            Self::Eip1559(tx) => tx.signature_hash(),
            Self::Eip4844(tx) => tx.signature_hash(),
            Self::Eip7702(tx) => tx.signature_hash(),
            Self::Seismic(tx) => tx.signature_hash(),
        }
    }

    /// Return the transaction signature (ECDSA or ML-DSA-65).
    pub fn signature(&self) -> SeismicSignature {
        match self {
            Self::Legacy(tx) => SeismicSignature::Ecdsa(*tx.signature()),
            Self::Eip2930(tx) => tx.signature().clone(),
            Self::Eip1559(tx) => tx.signature().clone(),
            Self::Eip4844(tx) => SeismicSignature::Ecdsa(*tx.signature()),
            Self::Eip7702(tx) => SeismicSignature::Ecdsa(*tx.signature()),
            Self::Seismic(tx) => tx.signature().clone(),
        }
    }

    /// Returns an Ethereum-compatible view of this envelope for default JSON-RPC responses.
    ///
    /// For `Eip2930`, `Eip1559`, and `Seismic` transactions carrying an ML-DSA-65 signature,
    /// replaces the signature with its redacted compat form (`PqSignature::default()`) while
    /// **preserving the original transaction hash**. ECDSA transactions are returned unchanged.
    pub fn into_eth_compat(self) -> Self {
        match self {
            Self::Eip2930(tx) if tx.signature().is_pq() => {
                let (inner, sig, hash) = SeismicSignedTx::into_parts(tx);
                Self::Eip2930(Signed::new_unchecked(inner, sig.redacted_for_eth_compat(), hash))
            }
            Self::Eip1559(tx) if tx.signature().is_pq() => {
                let (inner, sig, hash) = SeismicSignedTx::into_parts(tx);
                Self::Eip1559(Signed::new_unchecked(inner, sig.redacted_for_eth_compat(), hash))
            }
            Self::Seismic(tx) if tx.signature().is_pq() => {
                let (inner, sig, hash) = SeismicSignedTx::into_parts(tx);
                Self::Seismic(Signed::new_unchecked(inner, sig.redacted_for_eth_compat(), hash))
            }
            other => other,
        }
    }

    /// Return the [`SeismicTxType`] of the inner txn.
    pub const fn tx_type(&self) -> SeismicTxType {
        match self {
            Self::Legacy(_) => SeismicTxType::Legacy,
            Self::Eip2930(_) => SeismicTxType::Eip2930,
            Self::Eip1559(_) => SeismicTxType::Eip1559,
            Self::Eip4844(_) => SeismicTxType::Eip4844,
            Self::Eip7702(_) => SeismicTxType::Eip7702,
            Self::Seismic(_) => SeismicTxType::Seismic,
        }
    }

    /// Returns the inner transaction hash.
    pub fn tx_hash(&self) -> B256 {
        match self {
            Self::Legacy(tx) => *tx.hash(),
            Self::Eip1559(tx) => *tx.hash(),
            Self::Eip2930(tx) => *tx.hash(),
            Self::Eip4844(tx) => *tx.hash(),
            Self::Eip7702(tx) => *tx.hash(),
            Self::Seismic(tx) => *tx.hash(),
        }
    }

    /// Return the length of the inner txn, including type byte length
    pub fn eip2718_encoded_length(&self) -> usize {
        match self {
            Self::Legacy(t) => t.eip2718_encoded_length(),
            Self::Eip2930(t) => SeismicSignedTx::eip2718_encoded_length(t),
            Self::Eip1559(t) => SeismicSignedTx::eip2718_encoded_length(t),
            Self::Eip4844(t) => t.eip2718_encoded_length(),
            Self::Eip7702(t) => t.eip2718_encoded_length(),
            Self::Seismic(t) => SeismicSignedTx::eip2718_encoded_length(t),
        }
    }
}

impl SeismicTxEnvelope {
    /// Whether the transaction may carry its signature on this chain ([`supports_signature`]).
    ///
    /// RLP decoding already guarantees this. An envelope built another way (from JSON, or with
    /// `into_signed`) is only checked here, so sender recovery calls it first.
    fn has_supported_signature(&self) -> bool {
        match self {
            // These hold a plain ECDSA signature, which they always support.
            Self::Legacy(_) | Self::Eip4844(_) | Self::Eip7702(_) => true,
            Self::Eip2930(tx) => supports_signature(self, tx.signature()),
            Self::Eip1559(tx) => supports_signature(self, tx.signature()),
            Self::Seismic(tx) => supports_signature(self, tx.signature()),
        }
    }
}

impl alloy_consensus::transaction::SignerRecoverable for SeismicTxEnvelope {
    fn recover_signer(&self) -> Result<Address, alloy_consensus::crypto::RecoveryError> {
        if !self.has_supported_signature() {
            return Err(alloy_consensus::crypto::RecoveryError::new());
        }
        match self {
            Self::Legacy(tx) => alloy_consensus::crypto::secp256k1::recover_signer(
                tx.signature(),
                tx.signature_hash(),
            ),
            Self::Eip2930(tx) => SeismicSignedTx::recover_signer(tx),
            Self::Eip1559(tx) => SeismicSignedTx::recover_signer(tx),
            Self::Eip4844(tx) => alloy_consensus::crypto::secp256k1::recover_signer(
                tx.signature(),
                tx.signature_hash(),
            ),
            Self::Eip7702(tx) => alloy_consensus::crypto::secp256k1::recover_signer(
                tx.signature(),
                tx.signature_hash(),
            ),
            Self::Seismic(tx) => SeismicSignedTx::recover_signer(tx),
        }
    }

    fn recover_signer_unchecked(&self) -> Result<Address, alloy_consensus::crypto::RecoveryError> {
        if !self.has_supported_signature() {
            return Err(alloy_consensus::crypto::RecoveryError::new());
        }
        match self {
            Self::Legacy(tx) => alloy_consensus::crypto::secp256k1::recover_signer_unchecked(
                tx.signature(),
                tx.signature_hash(),
            ),
            Self::Eip2930(tx) => SeismicSignedTx::recover_signer_unchecked(tx),
            Self::Eip1559(tx) => SeismicSignedTx::recover_signer_unchecked(tx),
            Self::Eip4844(tx) => alloy_consensus::crypto::secp256k1::recover_signer_unchecked(
                tx.signature(),
                tx.signature_hash(),
            ),
            Self::Eip7702(tx) => alloy_consensus::crypto::secp256k1::recover_signer_unchecked(
                tx.signature(),
                tx.signature_hash(),
            ),
            Self::Seismic(tx) => SeismicSignedTx::recover_signer_unchecked(tx),
        }
    }
}

impl Encodable for SeismicTxEnvelope {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        self.network_encode(out)
    }

    fn length(&self) -> usize {
        self.network_len()
    }
}

impl Decodable for SeismicTxEnvelope {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Ok(Self::network_decode(buf)?)
    }
}

impl<Eip4844> SeismicTxEnvelope<Eip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + SignableTransaction<Signature>,
{
    /// Shared typed-decode body for both the strict [`Decodable2718`] impl and the
    /// permissive [`Self::decode_2718_permit_seismic_calls`] entry point.
    ///
    /// When `reject_signed_reads` is `true` (block / mempool / p2p / `eth_sendRawTransaction`
    /// paths), any seismic transaction carrying `signed_read = true` is rejected at decode
    /// time, regardless of `to`. Signed reads are intended for the RPC `eth_call` path only;
    /// allowing them through would let an attacker who intercepted a signed `eth_call` payload
    /// replay it as an actual state-changing transaction.
    fn typed_decode_inner(
        ty: u8,
        buf: &mut &[u8],
        reject_signed_reads: bool,
    ) -> Eip2718Result<Self> {
        match ty.try_into().map_err(|_| Eip2718Error::UnexpectedType(ty))? {
            SeismicTxType::Eip2930 => {
                Ok(Self::Eip2930(SeismicSigned::<TxEip2930>::rlp_decode(buf)?))
            }
            SeismicTxType::Eip1559 => {
                Ok(Self::Eip1559(SeismicSigned::<TxEip1559>::rlp_decode(buf)?))
            }
            SeismicTxType::Eip4844 => Ok(Self::Eip4844(Eip4844::rlp_decode_signed(buf)?)),
            SeismicTxType::Eip7702 => Ok(Self::Eip7702(TxEip7702::rlp_decode_signed(buf)?)),
            SeismicTxType::Seismic => {
                let tx = SeismicSigned::<TxSeismic>::rlp_decode(buf)?;
                // TODO(samlaf): transform this replaying-signed-read-as-write invariant
                // into a cryptographic property of the signature scheme rather than a runtime
                // check. Right now if anyone adds a new ingress path (like we had
                // for eip-712 signatures) that doesn't go through this 2718 decode
                // has a potential to have a replayability bug. We should probably
                // remove the `signed_read` byte from the tx rlp and instead
                // make signed-reads simply sign a different hash preimage than writes,
                // making signature replay between the two intents impossible: `ecrecover` on the
                // write preimage returns a garbage address unrelated to the original signer.
                if reject_signed_reads && tx.tx().seismic_elements.signed_read {
                    return Err(alloy_rlp::Error::Custom(
                        "signed-read seismic transactions cannot appear in blocks or the mempool",
                    )
                    .into());
                }
                Ok(Self::Seismic(tx))
            }
            SeismicTxType::Legacy => {
                Err(alloy_rlp::Error::Custom("type-0 eip2718 transactions are not supported")
                    .into())
            }
        }
    }

    /// Decode an EIP-2718 transaction, permissively accepting seismic transactions
    /// with `signed_read = true`.
    ///
    /// Intended for the RPC `eth_call` raw-bytes path, which legitimately receives
    /// signed seismic read requests. **Do not** use this for block, mempool, p2p, or
    /// `eth_sendRawTransaction` decoding — those paths must go through the strict
    /// [`Decodable2718::decode_2718`] to ensure signed-read payloads cannot be
    /// replayed as state-changing transactions.
    pub fn decode_2718_permit_seismic_calls(buf: &mut &[u8]) -> Eip2718Result<Self> {
        match Self::extract_type_byte(buf) {
            Some(ty) => {
                buf.advance(1);
                Self::typed_decode_inner(ty, buf, false)
            }
            None => Self::fallback_decode(buf),
        }
    }
}

impl<Eip4844> Decodable2718 for SeismicTxEnvelope<Eip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + SignableTransaction<Signature>,
{
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        Self::typed_decode_inner(ty, buf, true)
    }

    fn fallback_decode(buf: &mut &[u8]) -> Eip2718Result<Self> {
        Ok(Self::Legacy(TxLegacy::rlp_decode_signed(buf)?))
    }
}

impl Encodable2718 for SeismicTxEnvelope {
    fn type_flag(&self) -> Option<u8> {
        match self {
            Self::Legacy(_) => None,
            Self::Eip2930(_) => Some(SeismicTxType::Eip2930 as u8),
            Self::Eip1559(_) => Some(SeismicTxType::Eip1559 as u8),
            Self::Eip4844(_) => Some(SeismicTxType::Eip4844 as u8),
            Self::Eip7702(_) => Some(SeismicTxType::Eip7702 as u8),
            Self::Seismic(_) => Some(SeismicTxType::Seismic as u8),
        }
    }

    fn encode_2718_len(&self) -> usize {
        self.eip2718_encoded_length()
    }

    fn encode_2718(&self, out: &mut dyn alloy_rlp::BufMut) {
        match self {
            // Legacy transactions have no difference between network and 2718
            Self::Legacy(tx) => tx.eip2718_encode(out),
            Self::Eip2930(tx) => {
                SeismicSignedTx::eip2718_encode(tx, out);
            }
            Self::Eip1559(tx) => {
                SeismicSignedTx::eip2718_encode(tx, out);
            }
            Self::Eip4844(tx) => {
                tx.eip2718_encode(out);
            }
            Self::Eip7702(tx) => {
                tx.eip2718_encode(out);
            }
            Self::Seismic(tx) => {
                SeismicSignedTx::eip2718_encode(tx, out);
            }
        }
    }

    fn trie_hash(&self) -> B256 {
        match self {
            Self::Legacy(tx) => *tx.hash(),
            Self::Eip1559(tx) => *tx.hash(),
            Self::Eip2930(tx) => *tx.hash(),
            Self::Eip4844(tx) => *tx.hash(),
            Self::Eip7702(tx) => *tx.hash(),
            Self::Seismic(tx) => *tx.hash(),
        }
    }
}

#[cfg(feature = "serde")]
impl Decodable712 for SeismicTxEnvelope {
    fn decode_712(typed_data: &TypedDataRequest) -> Eip712Result<Self> {
        Ok(Self::Seismic(typed_data.decode_tx()?))
    }
}

#[cfg(feature = "serde")]
mod serde_from {
    //! NB: Why do we need this?
    //!
    //! Because the tag may be missing, we need an abstraction over tagged (with
    //! type) and untagged (always legacy). This is [`MaybeTaggedTxEnvelope`].
    //!
    //! The tagged variant is [`TaggedTxEnvelope`], which always has a type tag.
    //!
    //! We serialize via [`TaggedTxEnvelope`] and deserialize via
    //! [`MaybeTaggedTxEnvelope`].
    use super::*;

    use alloy_consensus::transaction::TxHashable;
    use serde::{de::IgnoredAny, Deserialize, Deserializer};

    // Look for explicit PQ fields independently of the ECDSA-only variants, whose
    // upstream deserializers would otherwise discard them as unknown fields.
    #[derive(Deserialize)]
    #[serde(bound(
        deserialize = "Eip4844: serde::de::DeserializeOwned + RlpEcdsaEncodableTx + Clone + serde::Serialize"
    ))]
    pub(crate) struct EnvelopeJson<Eip4844>
    where
        Eip4844: RlpEcdsaEncodableTx + Clone + serde::de::DeserializeOwned + serde::Serialize,
    {
        #[serde(flatten)]
        envelope: MaybeTaggedTxEnvelope<Eip4844>,
        #[serde(flatten)]
        pq: PqFields,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PqFields {
        #[serde(default, deserialize_with = "present")]
        signature_scheme: bool,
        #[serde(default, deserialize_with = "present")]
        pq_public_key: bool,
        #[serde(default, deserialize_with = "present")]
        pq_signature: bool,
    }

    fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| true)
    }

    impl<Eip4844> TryFrom<EnvelopeJson<Eip4844>> for SeismicTxEnvelope<Eip4844>
    where
        Eip4844: RlpEcdsaEncodableTx
            + RlpEcdsaDecodableTx
            + Clone
            + serde::de::DeserializeOwned
            + serde::Serialize
            + SignableTransaction<Signature>,
    {
        type Error = &'static str;

        fn try_from(value: EnvelopeJson<Eip4844>) -> Result<Self, Self::Error> {
            let envelope: Self = value.envelope.into();
            if let Self::Seismic(signed) = &envelope {
                if !supports_signature(signed.tx(), signed.signature()) {
                    return Err("unsupported signature or encapsulated key for seismic transaction");
                }
            }
            if value.pq.signature_scheme || value.pq.pq_public_key || value.pq.pq_signature {
                let expected = match &envelope {
                    Self::Eip2930(signed) if signed.signature().is_pq() => {
                        TxHashable::tx_hash(signed.tx(), signed.signature())
                    }
                    Self::Eip1559(signed) if signed.signature().is_pq() => {
                        TxHashable::tx_hash(signed.tx(), signed.signature())
                    }
                    Self::Seismic(signed) if signed.signature().is_pq() => {
                        TxHashable::tx_hash(signed.tx(), signed.signature())
                    }
                    _ => return Err("PQ fields require an admissible post-quantum signature"),
                };
                if expected != envelope.tx_hash() {
                    return Err("PQ transaction hash differs from its signed encoding");
                }
            }
            Ok(envelope)
        }
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(bound(
        deserialize = "Eip4844: serde::de::DeserializeOwned + RlpEcdsaEncodableTx + Clone + serde::Serialize"
    ))]
    #[serde(untagged)]
    pub(crate) enum MaybeTaggedTxEnvelope<Eip4844 = TxEip4844>
    where
        Eip4844: RlpEcdsaEncodableTx + Clone + serde::de::DeserializeOwned + serde::Serialize,
    {
        Tagged(TaggedTxEnvelope<Eip4844>),
        // Rejects a present `type`: a typed transaction that failed to parse above (for example
        // because of its signature) is an error, not a legacy transaction.
        #[serde(with = "alloy_consensus::transaction::untagged_legacy_serde")]
        Untagged(Signed<TxLegacy>),
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    #[serde(bound(
        deserialize = "Eip4844: serde::de::DeserializeOwned + RlpEcdsaEncodableTx + Clone + serde::Serialize"
    ))]
    #[serde(tag = "type")]
    pub(crate) enum TaggedTxEnvelope<Eip4844 = TxEip4844>
    where
        Eip4844: RlpEcdsaEncodableTx + Clone + serde::de::DeserializeOwned + serde::Serialize,
    {
        #[serde(
            rename = "0x0",
            alias = "0x00",
            with = "alloy_consensus::transaction::signed_legacy_serde"
        )]
        Legacy(Signed<TxLegacy>),
        #[serde(rename = "0x1", alias = "0x01")]
        Eip2930(SeismicSigned<TxEip2930>),
        #[serde(rename = "0x2", alias = "0x02")]
        Eip1559(SeismicSigned<TxEip1559>),
        #[serde(rename = "0x3", alias = "0x03")]
        Eip4844(Signed<Eip4844>),
        #[serde(rename = "0x4", alias = "0x04")]
        Eip7702(Signed<TxEip7702>),
        #[serde(rename = "0x4A", alias = "0x4a")]
        Seismic(SeismicSigned<TxSeismic>),
    }

    impl<Eip4844> From<MaybeTaggedTxEnvelope<Eip4844>> for SeismicTxEnvelope<Eip4844>
    where
        Eip4844: RlpEcdsaEncodableTx
            + RlpEcdsaDecodableTx
            + Clone
            + serde::de::DeserializeOwned
            + serde::Serialize
            + SignableTransaction<Signature>,
    {
        fn from(value: MaybeTaggedTxEnvelope<Eip4844>) -> Self {
            match value {
                MaybeTaggedTxEnvelope::Tagged(tagged) => tagged.into(),
                MaybeTaggedTxEnvelope::Untagged(tx) => Self::Legacy(tx),
            }
        }
    }

    impl<Eip4844> From<TaggedTxEnvelope<Eip4844>> for SeismicTxEnvelope<Eip4844>
    where
        Eip4844: RlpEcdsaEncodableTx
            + RlpEcdsaDecodableTx
            + Clone
            + serde::de::DeserializeOwned
            + serde::Serialize
            + SignableTransaction<Signature>,
    {
        fn from(value: TaggedTxEnvelope<Eip4844>) -> Self {
            match value {
                TaggedTxEnvelope::Legacy(signed) => Self::Legacy(signed),
                TaggedTxEnvelope::Eip2930(signed) => Self::Eip2930(signed),
                TaggedTxEnvelope::Eip1559(signed) => Self::Eip1559(signed),
                TaggedTxEnvelope::Eip4844(signed) => Self::Eip4844(signed),
                TaggedTxEnvelope::Eip7702(signed) => Self::Eip7702(signed),
                TaggedTxEnvelope::Seismic(tx) => Self::Seismic(tx),
            }
        }
    }

    impl<Eip4844> From<SeismicTxEnvelope<Eip4844>> for TaggedTxEnvelope<Eip4844>
    where
        Eip4844: RlpEcdsaEncodableTx
            + RlpEcdsaDecodableTx
            + Clone
            + serde::de::DeserializeOwned
            + serde::Serialize
            + SignableTransaction<Signature>,
    {
        fn from(value: SeismicTxEnvelope<Eip4844>) -> Self {
            match value {
                SeismicTxEnvelope::Legacy(signed) => Self::Legacy(signed),
                SeismicTxEnvelope::Eip2930(signed) => Self::Eip2930(signed),
                SeismicTxEnvelope::Eip1559(signed) => Self::Eip1559(signed),
                SeismicTxEnvelope::Eip4844(signed) => Self::Eip4844(signed),
                SeismicTxEnvelope::Eip7702(signed) => Self::Eip7702(signed),
                SeismicTxEnvelope::Seismic(tx) => Self::Seismic(tx),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{address_from_public_key, PqSignature};
    use alloy_consensus::transaction::SignerRecoverable;
    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{keccak256, Address, Signature, U256};
    use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme, TxSigningKey};

    #[cfg(feature = "serde")]
    use alloy_primitives::hex;

    fn pq_signing_key() -> TxSigningKey {
        TxSignatureScheme::signing_key_from_seed(&[7u8; 32])
    }

    fn pq_address() -> Address {
        address_from_public_key(&TxSignatureScheme::public_key(&pq_signing_key()))
    }

    fn pq_sign(tx: &impl SignableTransaction<SeismicSignature>) -> SeismicSignature {
        SeismicSignature::ml_dsa65_sign(&pq_signing_key(), &tx.signature_hash())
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

    fn sample_seismic_with_auth_list() -> TxSeismic {
        let auth = Authorization {
            chain_id: U256::from(5124),
            address: Address::repeat_byte(0x11),
            nonce: 0,
        };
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
        TxEip2930 {
            chain_id: 5124,
            nonce: 3,
            gas_price: 10,
            gas_limit: 21_000,
            ..Default::default()
        }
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
        let legacy: SeismicTxEnvelope = SignableTransaction::<Signature>::into_signed(
            sample_legacy(),
            Signature::test_signature(),
        )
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

        let envelope: SeismicTxEnvelope = SignableTransaction::<Signature>::into_signed(
            sample_legacy(),
            Signature::test_signature(),
        )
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
        assert!(convert(sample_seismic(), pq_sign(&sample_seismic()))
            .unwrap()
            .as_seismic()
            .is_some());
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
            assert_eq!(
                serde_json::from_value::<SeismicTxEnvelope>(json.clone()).unwrap(),
                envelope
            );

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
        let legacy: SeismicTxEnvelope = SignableTransaction::<Signature>::into_signed(
            sample_legacy(),
            Signature::test_signature(),
        )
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

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde_roundtrip_deposit() {
        use alloy_primitives::b256;

        use crate::TxSeismicElements;

        let tx = TxSeismic {
            gas_payment: crate::GasPayment::Auto,
            chain_id: 4u64,
            nonce: 2,
            gas_price: 1000000000,
            gas_limit: 100000,
            to: Address::from_slice(&hex!("d3e8763675e4c425df46cc3b5c0f6cbdac396046")).into(),
            value: U256::from(1000000000000000u64),
            seismic_elements: TxSeismicElements::default(),
            input:  hex!("a22cb4650000000000000000000000005eee75727d804a2b13038928d36f8b188945a57a0000000000000000000000000000000000000000000000000000000000000000").into(),
            authorization_list: vec![],
        };

        let sig = Signature::from_scalars_and_parity(
            b256!("840cfc572845f5786e702984c2a582528cad4b49b2a10b9db1be7fca90058565"),
            b256!("25e7109ceb98168d95b09b18bbf6b685130e0562f233877d492b94eee0c5b6d1"),
            false,
        );
        let tx_envelope = SeismicTxEnvelope::Seismic(
            SignableTransaction::<SeismicSignature>::into_signed(tx, sig.into()),
        );
        let serialized = serde_json::to_string(&tx_envelope).unwrap();
        let deserialized: SeismicTxEnvelope = serde_json::from_str(&serialized).unwrap();

        assert_eq!(tx_envelope, deserialized);
    }

    #[test]
    fn eip1559_decode() {
        let tx = TxEip1559 {
            chain_id: 1u64,
            nonce: 2,
            max_fee_per_gas: 3,
            max_priority_fee_per_gas: 4,
            gas_limit: 5,
            to: Address::left_padding_from(&[6]).into(),
            value: U256::from(7_u64),
            input: vec![8].into(),
            access_list: Default::default(),
        };
        let sig = Signature::test_signature();
        let tx_signed = SignableTransaction::<Signature>::into_signed(tx, sig);
        let envelope: SeismicTxEnvelope = tx_signed.into();
        let encoded = envelope.encoded_2718();
        let mut slice = encoded.as_slice();
        let decoded = SeismicTxEnvelope::<TxEip1559>::decode_2718(&mut slice).unwrap();
        assert!(matches!(decoded, SeismicTxEnvelope::Eip1559(_)));
    }

    /// Build a signed seismic tx envelope for decode testing.
    fn signed_seismic_envelope(signed_read: bool, to: TxKind) -> Vec<u8> {
        let tx = TxSeismic {
            gas_payment: crate::GasPayment::Auto,
            chain_id: 1,
            nonce: 0,
            gas_price: 1,
            gas_limit: 21_000,
            to,
            value: U256::ZERO,
            seismic_elements: TxSeismicElements { signed_read, ..Default::default() },
            input: Default::default(),
            authorization_list: vec![],
        };
        let sig = Signature::test_signature();
        let envelope: SeismicTxEnvelope = SeismicTxEnvelope::Seismic(SignableTransaction::<
            SeismicSignature,
        >::into_signed(
            tx, sig.into()
        ));
        envelope.encoded_2718()
    }

    /// Strict [`Decodable2718::decode_2718`] must reject a signed-read seismic tx
    /// that has a non-create `to` — this is the block/mempool/p2p guard.
    #[test]
    fn strict_decode_rejects_signed_read_write() {
        let encoded = signed_seismic_envelope(true, Address::left_padding_from(&[1]).into());

        let mut slice = encoded.as_slice();
        let result = <SeismicTxEnvelope>::decode_2718(&mut slice);

        assert!(
            result.is_err(),
            "strict decode must reject signed-read seismic tx with non-create `to`"
        );
    }

    /// Permissive decoder accepts the same bytes — this is the eth_call path.
    #[test]
    fn permissive_decode_accepts_signed_read_write() {
        let encoded = signed_seismic_envelope(true, Address::left_padding_from(&[1]).into());

        let mut slice = encoded.as_slice();
        let decoded = <SeismicTxEnvelope>::decode_2718_permit_seismic_calls(&mut slice)
            .expect("permissive decode must accept signed-read seismic tx");

        assert!(
            matches!(decoded, SeismicTxEnvelope::Seismic(ref s) if s.tx().seismic_elements.signed_read)
        );
    }

    /// Non-signed-read seismic txs are valid on both paths.
    #[test]
    fn both_decoders_accept_non_signed_read() {
        let encoded = signed_seismic_envelope(false, Address::left_padding_from(&[1]).into());

        let mut slice = encoded.as_slice();
        <SeismicTxEnvelope>::decode_2718(&mut slice)
            .expect("strict decode must accept non-signed-read seismic tx");

        let mut slice = encoded.as_slice();
        <SeismicTxEnvelope>::decode_2718_permit_seismic_calls(&mut slice)
            .expect("permissive decode must accept non-signed-read seismic tx");
    }

    /// Signed reads are rejected regardless of `to`: a contract-creation tx (`to = Create`)
    /// with `signed_read = true` is rejected by the strict decoder just like a signed-read call.
    #[test]
    fn strict_decode_rejects_signed_read_create() {
        let encoded = signed_seismic_envelope(true, TxKind::Create);

        let mut slice = encoded.as_slice();
        assert!(
            <SeismicTxEnvelope>::decode_2718(&mut slice).is_err(),
            "strict decode must reject signed-read + create"
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn into_eth_compat_preserves_hash_and_redacts_pq_signature_only() {
        use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme};

        let sk = TxSignatureScheme::signing_key_from_seed(&[9u8; 32]);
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
        let pq_sig = SeismicSignature::ml_dsa65_sign(&sk, &prehash);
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
}
