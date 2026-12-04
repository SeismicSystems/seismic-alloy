//! Transaction envelope types and utilities
use crate::{
    InputDecryptionElements, InputDecryptionElementsError, PqSignable, PqSignature, PqSigned,
    PqSignedTx, SeismicTxType, SeismicTypedTransaction, TxSeismic, TxSeismicElements,
    TxSeismicMetadata,
};
use alloy_consensus::{
    transaction::{RlpEcdsaDecodableTx, RlpEcdsaEncodableTx},
    Transaction, TxEip1559, TxEip2930, TxEip4844, TxEip4844Variant, TxEip7702, TxLegacy, Typed2718,
};
use alloy_eips::{
    eip2718::{Decodable2718, Eip2718Error, Eip2718Result, Encodable2718},
    eip2930::AccessList,
    eip7702::SignedAuthorization,
};
use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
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
        serialize = "Eip4844: serde::Serialize + Transaction + alloy_consensus::transaction::RlpEcdsaEncodableTx + Clone + PqSignable",
        deserialize = "Eip4844: serde::de::DeserializeOwned + Transaction + alloy_consensus::transaction::RlpEcdsaEncodableTx + Clone + PqSignable"
    ))
)]
#[cfg_attr(
    feature = "serde",
    serde(
        into = "serde_from::TaggedTxEnvelope<Eip4844>",
        from = "serde_from::MaybeTaggedTxEnvelope<Eip4844>"
    )
)]
pub enum SeismicTxEnvelope<Eip4844 = TxEip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + PqSignable,
{
    /// An untagged [`TxLegacy`].
    Legacy(PqSigned<TxLegacy>),
    /// A [`TxEip2930`] tagged with type 1.
    Eip2930(PqSigned<TxEip2930>),
    /// A [`TxEip1559`] tagged with type 2.
    Eip1559(PqSigned<TxEip1559>),
    /// A TxEip4844 tagged with type 3.
    /// An EIP-4844 transaction has two network representations:
    /// 1 - The transaction itself, which is a regular RLP-encoded transaction and used to retrieve
    /// historical transactions..
    ///
    /// 2 - The transaction with a sidecar, which is the form used to
    /// send transactions to the network.
    Eip4844(PqSigned<Eip4844>),
    /// A [`TxEip7702`] tagged with type 4.
    Eip7702(PqSigned<TxEip7702>),
    /// A [`TxSeismic`] tagged with type 0x4A.
    Seismic(PqSigned<TxSeismic>),
}

/// The Seismic transaction envelope with concrete `TxEip4844Variant` type.
pub type TxEnvelope = SeismicTxEnvelope<TxEip4844Variant>;

impl From<PqSigned<TxLegacy>> for SeismicTxEnvelope {
    fn from(v: PqSigned<TxLegacy>) -> Self {
        Self::Legacy(v)
    }
}

impl From<PqSigned<TxEip2930>> for SeismicTxEnvelope {
    fn from(v: PqSigned<TxEip2930>) -> Self {
        Self::Eip2930(v)
    }
}

impl From<PqSigned<TxEip1559>> for SeismicTxEnvelope {
    fn from(v: PqSigned<TxEip1559>) -> Self {
        Self::Eip1559(v)
    }
}

impl<Eip4844> From<PqSigned<Eip4844>> for SeismicTxEnvelope<Eip4844>
where
    Eip4844: RlpEcdsaEncodableTx
        + RlpEcdsaDecodableTx
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + PqSignable,
{
    fn from(v: PqSigned<Eip4844>) -> Self {
        Self::Eip4844(v)
    }
}

impl From<PqSigned<TxEip7702>> for SeismicTxEnvelope {
    fn from(v: PqSigned<TxEip7702>) -> Self {
        Self::Eip7702(v)
    }
}

impl From<PqSigned<TxSeismic>> for SeismicTxEnvelope {
    fn from(v: PqSigned<TxSeismic>) -> Self {
        Self::Seismic(v)
    }
}

impl From<SeismicTxEnvelope> for PqSigned<SeismicTypedTransaction> {
    fn from(value: SeismicTxEnvelope) -> Self {
        match value {
            SeismicTxEnvelope::Legacy(tx) => {
                let (tx, sig, hash) = tx.into_parts();
                PqSigned::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Eip2930(tx_eip2930) => {
                let (tx, sig, hash) = tx_eip2930.into_parts();
                PqSigned::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Eip1559(tx_eip1559) => {
                let (tx, sig, hash) = tx_eip1559.into_parts();
                PqSigned::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Eip4844(tx_eip4844) => {
                let (tx, sig, hash) = tx_eip4844.into_parts();
                PqSigned::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Eip7702(tx_eip7702) => {
                let (tx, sig, hash) = tx_eip7702.into_parts();
                PqSigned::new_unchecked(tx.into(), sig, hash)
            }
            SeismicTxEnvelope::Seismic(tx_seismic) => {
                let (tx, sig, hash) = tx_seismic.into_parts();
                PqSigned::new_unchecked(tx.into(), sig, hash)
            }
        }
    }
}

impl Hash for SeismicTxEnvelope {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.trie_hash().hash(state);
    }
}

impl From<PqSigned<SeismicTypedTransaction>> for SeismicTxEnvelope {
    fn from(value: PqSigned<SeismicTypedTransaction>) -> Self {
        let (tx, sig, hash) = value.into_parts();
        match tx {
            SeismicTypedTransaction::Legacy(tx_legacy) => {
                let tx = PqSigned::new_unchecked(tx_legacy, sig, hash);
                Self::Legacy(tx)
            }
            SeismicTypedTransaction::Eip2930(tx_eip2930) => {
                let tx = PqSigned::new_unchecked(tx_eip2930, sig, hash);
                Self::Eip2930(tx)
            }
            SeismicTypedTransaction::Eip1559(tx_eip1559) => {
                let tx = PqSigned::new_unchecked(tx_eip1559, sig, hash);
                Self::Eip1559(tx)
            }
            SeismicTypedTransaction::Eip4844(tx_eip4844) => {
                let tx = PqSigned::new_unchecked(tx_eip4844, sig, hash);
                Self::Eip4844(tx)
            }
            SeismicTypedTransaction::Eip7702(tx_eip7702) => {
                let tx = PqSigned::new_unchecked(tx_eip7702, sig, hash);
                Self::Eip7702(tx)
            }
            SeismicTypedTransaction::Seismic(tx_seismic) => {
                let tx = PqSigned::new_unchecked(tx_seismic, sig, hash);
                Self::Seismic(tx)
            }
        }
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
        + PqSignable,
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
    pub const fn as_legacy(&self) -> Option<&PqSigned<TxLegacy>> {
        match self {
            Self::Legacy(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip2930`] variant if the transaction is an EIP-2930 transaction.
    pub const fn as_eip2930(&self) -> Option<&PqSigned<TxEip2930>> {
        match self {
            Self::Eip2930(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip1559`] variant if the transaction is an EIP-1559 transaction.
    pub const fn as_eip1559(&self) -> Option<&PqSigned<TxEip1559>> {
        match self {
            Self::Eip1559(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip4844`] variant if the transaction is an EIP-4844 transaction.
    pub const fn as_eip4844(&self) -> Option<&PqSigned<Eip4844>> {
        match self {
            Self::Eip4844(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns the [`TxEip1559`] variant if the transaction is an EIP-1559 transaction.
    pub const fn as_seismic(&self) -> Option<&PqSigned<TxSeismic>> {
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

    /// Return the reference to signature.
    pub const fn signature(&self) -> &PqSignature {
        match self {
            Self::Legacy(tx) => tx.signature(),
            Self::Eip2930(tx) => tx.signature(),
            Self::Eip1559(tx) => tx.signature(),
            Self::Eip4844(tx) => tx.signature(),
            Self::Eip7702(tx) => tx.signature(),
            Self::Seismic(tx) => tx.signature(),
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
            Self::Eip2930(t) => t.eip2718_encoded_length(),
            Self::Eip1559(t) => t.eip2718_encoded_length(),
            Self::Eip4844(t) => t.eip2718_encoded_length(),
            Self::Eip7702(t) => t.eip2718_encoded_length(),
            Self::Seismic(t) => t.eip2718_encoded_length(),
        }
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
        + PqSignable,
{
    /// Generates only what decoding accepts.
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let signature = PqSignature::arbitrary(u)?;
        Ok(match u.int_in_range(0..=2)? {
            0 => Self::Eip2930(PqSigned::new_unhashed(TxEip2930::arbitrary(u)?, signature)),
            1 => Self::Eip1559(PqSigned::new_unhashed(TxEip1559::arbitrary(u)?, signature)),
            _ => Self::Seismic(PqSigned::new_unhashed(TxSeismic::arbitrary(u)?, signature)),
        })
    }
}

impl alloy_consensus::transaction::SignerRecoverable for SeismicTxEnvelope {
    fn recover_signer(&self) -> Result<Address, alloy_consensus::crypto::RecoveryError> {
        if !crate::supports_pq_signature(self) {
            return Err(alloy_consensus::crypto::RecoveryError::new());
        }
        self.signature().recover_signer(&self.signature_hash())
    }

    fn recover_signer_unchecked(&self) -> Result<Address, alloy_consensus::crypto::RecoveryError> {
        self.recover_signer()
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
        + PqSignable,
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
            SeismicTxType::Eip2930 => Ok(Self::Eip2930(PqSigned::rlp_decode(buf)?)),
            SeismicTxType::Eip1559 => Ok(Self::Eip1559(PqSigned::rlp_decode(buf)?)),
            // Blob proofs rest on KZG commitments, which are not post-quantum.
            SeismicTxType::Eip4844 => {
                Err(alloy_rlp::Error::Custom("eip4844 transactions are not supported").into())
            }
            // EIP-7702 authorizations are ECDSA signatures.
            SeismicTxType::Eip7702 => {
                Err(alloy_rlp::Error::Custom("eip7702 transactions are not supported").into())
            }
            SeismicTxType::Seismic => {
                let tx: PqSigned<TxSeismic> = PqSigned::rlp_decode(buf)?;
                if !tx.tx().authorization_list.is_empty() {
                    return Err(alloy_rlp::Error::Custom(
                        "eip7702 authorizations are not supported",
                    )
                    .into());
                }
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
        + PqSignable,
{
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Eip2718Result<Self> {
        Self::typed_decode_inner(ty, buf, true)
    }

    fn fallback_decode(_buf: &mut &[u8]) -> Eip2718Result<Self> {
        Err(alloy_rlp::Error::Custom("legacy transactions are not supported").into())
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
                tx.eip2718_encode(out);
            }
            Self::Eip1559(tx) => {
                tx.eip2718_encode(out);
            }
            Self::Eip4844(tx) => {
                tx.eip2718_encode(out);
            }
            Self::Eip7702(tx) => {
                tx.eip2718_encode(out);
            }
            Self::Seismic(tx) => {
                tx.eip2718_encode(out);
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

    #[derive(Debug, serde::Deserialize)]
    #[serde(bound(
        deserialize = "Eip4844: serde::de::DeserializeOwned + PqSignable + Clone + serde::Serialize"
    ))]
    #[serde(untagged)]
    pub(crate) enum MaybeTaggedTxEnvelope<Eip4844 = TxEip4844>
    where
        Eip4844: PqSignable + Clone + serde::de::DeserializeOwned + serde::Serialize,
    {
        Tagged(TaggedTxEnvelope<Eip4844>),
        Untagged(PqSigned<TxLegacy>),
    }

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    #[serde(bound(
        deserialize = "Eip4844: serde::de::DeserializeOwned + PqSignable + Clone + serde::Serialize"
    ))]
    #[serde(tag = "type")]
    pub(crate) enum TaggedTxEnvelope<Eip4844 = TxEip4844>
    where
        Eip4844: PqSignable + Clone + serde::de::DeserializeOwned + serde::Serialize,
    {
        #[serde(rename = "0x0", alias = "0x00")]
        Legacy(PqSigned<TxLegacy>),
        #[serde(rename = "0x1", alias = "0x01")]
        Eip2930(PqSigned<TxEip2930>),
        #[serde(rename = "0x2", alias = "0x02")]
        Eip1559(PqSigned<TxEip1559>),
        #[serde(rename = "0x3", alias = "0x03")]
        Eip4844(PqSigned<Eip4844>),
        #[serde(rename = "0x4", alias = "0x04")]
        Eip7702(PqSigned<TxEip7702>),
        #[serde(rename = "0x4A", alias = "0x4A")]
        Seismic(PqSigned<TxSeismic>),
    }

    impl<Eip4844> From<MaybeTaggedTxEnvelope<Eip4844>> for SeismicTxEnvelope<Eip4844>
    where
        Eip4844: RlpEcdsaEncodableTx
            + RlpEcdsaDecodableTx
            + Clone
            + serde::de::DeserializeOwned
            + serde::Serialize
            + PqSignable,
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
            + PqSignable,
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
            + PqSignable,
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
    use alloy_consensus::{transaction::SignerRecoverable, SignableTransaction};
    use alloy_primitives::{Address, Signature, U256};
    use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme, TxSigningKey};

    #[cfg(feature = "serde")]
    use alloy_primitives::hex;

    fn signing_key() -> TxSigningKey {
        TxSignatureScheme::signing_key_from_seed(&[1u8; 32])
    }

    fn sign<T: PqSignable>(tx: T) -> PqSigned<T> {
        let signature = PqSignature::sign(&signing_key(), &tx.signature_hash());
        tx.into_signed(signature)
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde_roundtrip_deposit() {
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

        let tx_envelope = SeismicTxEnvelope::Seismic(sign(tx));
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
        let envelope: SeismicTxEnvelope = sign(tx).into();
        let encoded = envelope.encoded_2718();
        let mut slice = encoded.as_slice();
        let decoded = SeismicTxEnvelope::<TxEip1559>::decode_2718(&mut slice).unwrap();
        assert!(matches!(decoded, SeismicTxEnvelope::Eip1559(_)));
    }

    fn seismic_tx() -> TxSeismic {
        TxSeismic { chain_id: 1, gas_limit: 21_000, ..Default::default() }
    }

    #[test]
    fn accepted_types_roundtrip_and_recover() {
        let sender = PqSignature::sign(&signing_key(), &B256::ZERO).signer();
        let envelopes: [SeismicTxEnvelope; 3] = [
            sign(TxEip2930 { chain_id: 1, nonce: 2, ..Default::default() }).into(),
            sign(TxEip1559 { chain_id: 1, nonce: 2, ..Default::default() }).into(),
            sign(seismic_tx()).into(),
        ];
        for envelope in envelopes {
            let encoded = envelope.encoded_2718();
            let decoded = <SeismicTxEnvelope>::decode_2718(&mut encoded.as_slice()).unwrap();
            assert_eq!(decoded, envelope);
            assert_eq!(decoded.tx_hash(), envelope.tx_hash());
            assert_eq!(decoded.recover_signer().unwrap(), sender);
        }
    }

    #[test]
    fn decode_rejects_unsupported_types() {
        let authorization = alloy_eips::eip7702::Authorization {
            chain_id: U256::from(1),
            address: Address::ZERO,
            nonce: 0,
        }
        .into_signed(Signature::test_signature());
        let envelopes: [SeismicTxEnvelope; 4] = [
            sign(TxLegacy::default()).into(),
            sign(TxEip4844::default()).into(),
            sign(TxEip7702::default()).into(),
            sign(TxSeismic { authorization_list: vec![authorization], ..seismic_tx() }).into(),
        ];
        for envelope in envelopes {
            assert!(envelope.recover_signer().is_err());
            let encoded = envelope.encoded_2718();
            assert!(<SeismicTxEnvelope>::decode_2718(&mut encoded.as_slice()).is_err());
            assert!(<SeismicTxEnvelope>::decode_2718_permit_seismic_calls(&mut encoded.as_slice())
                .is_err());
        }
    }

    #[test]
    fn a_signature_does_not_verify_for_another_transaction() {
        let signed = sign(seismic_tx());
        let other = TxSeismic { nonce: 1, ..seismic_tx() };
        let forged: SeismicTxEnvelope = other.into_signed(signed.signature().clone()).into();

        let encoded = forged.encoded_2718();
        let decoded = <SeismicTxEnvelope>::decode_2718(&mut encoded.as_slice()).unwrap();
        assert!(decoded.recover_signer().is_err());
        assert!(SeismicTxEnvelope::from(signed).recover_signer().is_ok());
    }

    #[test]
    fn arbitrary_envelopes_roundtrip() {
        let bytes = [0x5a; 16 * 1024];
        let mut u = arbitrary::Unstructured::new(&bytes);
        for _ in 0..3 {
            let mut envelope: SeismicTxEnvelope = arbitrary::Arbitrary::arbitrary(&mut u).unwrap();
            if let SeismicTxEnvelope::Seismic(tx) = &mut envelope {
                tx.tx_mut().seismic_elements.signed_read = false;
            }
            let encoded = envelope.encoded_2718();
            let decoded = <SeismicTxEnvelope>::decode_2718(&mut encoded.as_slice()).unwrap();
            assert_eq!(decoded, envelope);
        }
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
        let envelope: SeismicTxEnvelope = SeismicTxEnvelope::Seismic(sign(tx));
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
}
