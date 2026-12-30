//! Seismic Foundry transaction envelope, meant to mimic AnyTxEnvelope
use alloy_consensus::{error::ValueError, Transaction as TransactionTrait, Typed2718};
use alloy_eip7702::SignedAuthorization;
use alloy_network::{
    eip2718::{Decodable2718, Encodable2718},
    AnyTxEnvelope, UnknownTxEnvelope,
};
use alloy_primitives::{Address, Bytes, ChainId, Selector, TxKind, B256, U256};
use alloy_rpc_types_eth::AccessList;
use seismic_alloy_consensus::{
    InputDecryptionElements, InputDecryptionElementsError, SeismicTxEnvelope,
};

/// Seismic Foundry transaction envelope, meant to mimic AnyTxEnvelope
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum SeismicFoundryTxEnvelope {
    /// A transaction the Seismic network accepts (ECDSA on all 6 types; ML-DSA-65 on
    /// EIP-2930, EIP-1559, and Seismic `0x4A`).
    Seismic(SeismicTxEnvelope),
    /// A transaction with unknown type.
    Unknown(UnknownTxEnvelope),
}

impl SeismicFoundryTxEnvelope {
    /// Convert to AnyTxEnvelope.
    ///
    /// Returns an error for Seismic transactions, which have no AnyTxEnvelope
    /// representation.
    pub fn to_any_tx_envelope(&self) -> Result<AnyTxEnvelope, ValueError<&Self>> {
        match self {
            SeismicFoundryTxEnvelope::Unknown(tx) => Ok(AnyTxEnvelope::Unknown(tx.clone())),
            SeismicFoundryTxEnvelope::Seismic(_) => Err(ValueError::new_static(
                self,
                "Can't convert Seismic transaction to AnyTxEnvelope",
            )),
        }
    }

    /// Set the input of the transaction.
    ///
    /// Returns an error for unknown transaction types whose inner format is
    /// opaque.
    pub fn set_input(&mut self, input: Bytes) -> Result<(), &'static str> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => {
                InputDecryptionElements::set_input(tx, input)
                    .map_err(|_| "Can't set input for non-seismic transaction")?;
            }
            SeismicFoundryTxEnvelope::Unknown(_) => {
                return Err("Can't set input for unknown transaction");
            }
        }
        Ok(())
    }

    /// Returns an Ethereum-compatible view of this envelope for default JSON-RPC responses.
    pub fn into_eth_compat(self) -> Self {
        match self {
            Self::Seismic(tx) => Self::Seismic(tx.into_eth_compat()),
            other => other,
        }
    }
}

impl TryFrom<SeismicFoundryTxEnvelope> for AnyTxEnvelope {
    type Error = ValueError<SeismicFoundryTxEnvelope>;

    fn try_from(value: SeismicFoundryTxEnvelope) -> Result<Self, Self::Error> {
        match value {
            SeismicFoundryTxEnvelope::Unknown(tx) => Ok(AnyTxEnvelope::Unknown(tx)),
            v @ SeismicFoundryTxEnvelope::Seismic(_) => {
                Err(ValueError::new_static(v, "Can't convert Seismic transaction to AnyTxEnvelope"))
            }
        }
    }
}

impl Typed2718 for SeismicFoundryTxEnvelope {
    fn ty(&self) -> u8 {
        match self {
            Self::Seismic(tx) => tx.ty(),
            Self::Unknown(tx) => tx.ty(),
        }
    }
}

impl Encodable2718 for SeismicFoundryTxEnvelope {
    fn encode_2718(&self, out: &mut dyn alloy_primitives::bytes::BufMut) {
        match self {
            Self::Seismic(tx) => tx.encode_2718(out),
            Self::Unknown(tx) => AnyTxEnvelope::Unknown(tx.clone()).encode_2718(out),
        }
    }
    fn encode_2718_len(&self) -> usize {
        match self {
            Self::Seismic(tx) => tx.encode_2718_len(),
            Self::Unknown(tx) => AnyTxEnvelope::Unknown(tx.clone()).encode_2718_len(),
        }
    }

    fn trie_hash(&self) -> alloy_primitives::B256 {
        match self {
            Self::Seismic(tx) => tx.trie_hash(),
            Self::Unknown(tx) => AnyTxEnvelope::Unknown(tx.clone()).trie_hash(),
        }
    }
}

impl Decodable2718 for SeismicFoundryTxEnvelope {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> alloy_network::eip2718::Eip2718Result<Self> {
        // The strict decoder rejects every signed-read seismic tx. Signed reads are an RPC
        // `eth_call`-only construct; admitting one as a state transition (call or create)
        // would let an attacker replay an intercepted signed `eth_call` payload as a real
        // write. This is sanvil's (dev-tool) network decoder, gated for dev/prod parity with
        // the same guard in reth's consensus `SeismicTransactionSigned::typed_decode`.
        SeismicTxEnvelope::typed_decode(ty, buf).map(Self::Seismic)
    }

    fn fallback_decode(buf: &mut &[u8]) -> alloy_network::eip2718::Eip2718Result<Self> {
        SeismicTxEnvelope::fallback_decode(buf).map(Self::Seismic)
    }
}

impl TransactionTrait for SeismicFoundryTxEnvelope {
    fn chain_id(&self) -> Option<ChainId> {
        match self {
            Self::Seismic(tx) => tx.chain_id(),
            Self::Unknown(tx) => tx.chain_id(),
        }
    }

    fn nonce(&self) -> u64 {
        match self {
            Self::Seismic(tx) => tx.nonce(),
            Self::Unknown(tx) => tx.nonce(),
        }
    }

    fn gas_limit(&self) -> u64 {
        match self {
            Self::Seismic(tx) => tx.gas_limit(),
            Self::Unknown(tx) => tx.gas_limit(),
        }
    }

    /// Get `gas_price`.
    fn gas_price(&self) -> Option<u128> {
        match self {
            Self::Seismic(tx) => tx.gas_price(),
            Self::Unknown(tx) => tx.gas_price(),
        }
    }

    fn max_fee_per_gas(&self) -> u128 {
        match self {
            Self::Seismic(tx) => tx.max_fee_per_gas(),
            Self::Unknown(tx) => tx.max_fee_per_gas(),
        }
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        match self {
            Self::Seismic(tx) => tx.max_priority_fee_per_gas(),
            Self::Unknown(tx) => tx.max_priority_fee_per_gas(),
        }
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        match self {
            Self::Seismic(tx) => tx.max_fee_per_blob_gas(),
            Self::Unknown(tx) => tx.max_fee_per_blob_gas(),
        }
    }

    fn priority_fee_or_price(&self) -> u128 {
        match self {
            Self::Seismic(tx) => tx.priority_fee_or_price(),
            Self::Unknown(tx) => tx.priority_fee_or_price(),
        }
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        match self {
            Self::Seismic(tx) => tx.effective_gas_price(base_fee),
            Self::Unknown(tx) => tx.effective_gas_price(base_fee),
        }
    }

    fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        match self {
            Self::Seismic(tx) => tx.effective_tip_per_gas(base_fee),
            Self::Unknown(tx) => tx.effective_tip_per_gas(base_fee),
        }
    }

    fn is_dynamic_fee(&self) -> bool {
        match self {
            Self::Seismic(tx) => tx.is_dynamic_fee(),
            Self::Unknown(tx) => tx.is_dynamic_fee(),
        }
    }

    fn kind(&self) -> TxKind {
        match self {
            Self::Seismic(tx) => tx.kind(),
            Self::Unknown(tx) => tx.kind(),
        }
    }

    fn is_create(&self) -> bool {
        match self {
            Self::Seismic(tx) => tx.is_create(),
            Self::Unknown(tx) => tx.is_create(),
        }
    }

    fn to(&self) -> Option<Address> {
        match self {
            Self::Seismic(tx) => tx.to(),
            Self::Unknown(tx) => tx.to(),
        }
    }

    fn value(&self) -> U256 {
        match self {
            Self::Seismic(tx) => tx.value(),
            Self::Unknown(tx) => tx.value(),
        }
    }

    fn input(&self) -> &Bytes {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.input(),
            SeismicFoundryTxEnvelope::Unknown(tx) => tx.input(),
        }
    }

    fn function_selector(&self) -> Option<&Selector> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.function_selector(),
            SeismicFoundryTxEnvelope::Unknown(tx) => tx.function_selector(),
        }
    }

    fn access_list(&self) -> Option<&AccessList> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.access_list(),
            SeismicFoundryTxEnvelope::Unknown(tx) => tx.access_list(),
        }
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.blob_versioned_hashes(),
            SeismicFoundryTxEnvelope::Unknown(tx) => tx.blob_versioned_hashes(),
        }
    }

    fn blob_count(&self) -> Option<u64> {
        match self {
            Self::Seismic(tx) => tx.blob_count(),
            Self::Unknown(tx) => tx.blob_count(),
        }
    }

    #[inline]
    fn blob_gas_used(&self) -> Option<u64> {
        match self {
            Self::Seismic(tx) => tx.blob_gas_used(),
            Self::Unknown(tx) => tx.blob_gas_used(),
        }
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.authorization_list(),
            SeismicFoundryTxEnvelope::Unknown(tx) => tx.authorization_list(),
        }
    }

    fn authorization_count(&self) -> Option<u64> {
        match self {
            Self::Seismic(tx) => tx.authorization_count(),
            Self::Unknown(tx) => tx.authorization_count(),
        }
    }
}

impl TryFrom<SeismicFoundryTxEnvelope> for SeismicTxEnvelope {
    type Error = ValueError<SeismicFoundryTxEnvelope>;

    fn try_from(foundry_tx: SeismicFoundryTxEnvelope) -> Result<Self, Self::Error> {
        match foundry_tx {
            SeismicFoundryTxEnvelope::Seismic(tx) => Ok(tx),
            v @ SeismicFoundryTxEnvelope::Unknown(_) => Err(ValueError::new_static(
                v,
                "Can't convert unknown transaction to SeismicTxEnvelope",
            )),
        }
    }
}

impl InputDecryptionElements for SeismicFoundryTxEnvelope {
    fn get_decryption_elements(
        &self,
    ) -> Result<seismic_alloy_consensus::TxSeismicElements, InputDecryptionElementsError> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.get_decryption_elements(),
            SeismicFoundryTxEnvelope::Unknown(_) => {
                Err(InputDecryptionElementsError::UnsupportedTxType("Unknown".to_string()))
            }
        }
    }

    fn get_input(&self) -> Result<Bytes, InputDecryptionElementsError> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.get_input(),
            SeismicFoundryTxEnvelope::Unknown(tx) => Ok(tx.input().clone()),
        }
    }

    fn set_input(&mut self, data: Bytes) -> Result<(), InputDecryptionElementsError> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.set_input(data),
            SeismicFoundryTxEnvelope::Unknown(_) => {
                Err(InputDecryptionElementsError::UnsupportedTxType("Unknown".to_string()))
            }
        }
    }

    fn metadata(
        &self,
        sender: Address,
    ) -> Result<seismic_alloy_consensus::TxSeismicMetadata, InputDecryptionElementsError> {
        match self {
            SeismicFoundryTxEnvelope::Seismic(tx) => tx.metadata(sender),
            SeismicFoundryTxEnvelope::Unknown(_) => {
                Err(InputDecryptionElementsError::UnsupportedTxType("Unknown".to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::SignableTransaction;
    use alloy_primitives::{aliases::U96, Signature};
    use seismic_alloy_consensus::{SeismicSignature, TxSeismic, TxSeismicElements};
    use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme};

    /// Build the EIP-2718 bytes of a signed seismic tx with the given `signed_read`/`to`.
    fn encoded_seismic_tx(signed_read: bool, to: TxKind, use_pq: bool) -> Vec<u8> {
        let tx = TxSeismic {
            gas_payment: seismic_alloy_consensus::GasPayment::Auto,
            chain_id: 31337u64,
            nonce: 0,
            gas_price: 1,
            gas_limit: 21_000,
            to,
            value: U256::ZERO,
            input: Bytes::new(),
            seismic_elements: TxSeismicElements {
                encryption_nonce: U96::ZERO,
                signed_read,
                ..Default::default()
            },
            authorization_list: vec![],
        };
        let signature = if use_pq {
            SeismicSignature::ml_dsa65_sign(
                &TxSignatureScheme::signing_key_from_seed(&[1; 32]).unwrap(),
                &B256::ZERO,
            )
            .unwrap()
        } else {
            SeismicSignature::Ecdsa(Signature::new(U256::from(1u64), U256::from(1u64), false))
        };
        let envelope = SeismicFoundryTxEnvelope::Seismic(
            SignableTransaction::<SeismicSignature>::into_signed(tx, signature).into(),
        );
        let mut buf = Vec::new();
        envelope.encode_2718(&mut buf);
        buf
    }

    #[test]
    fn decode_2718_rejects_signed_read_write() {
        for use_pq in [false, true] {
            let encoded =
                encoded_seismic_tx(true, TxKind::Call(Address::with_last_byte(1)), use_pq);
            assert!(
                SeismicFoundryTxEnvelope::decode_2718(&mut &encoded[..]).is_err(),
                "sanvil decoder must reject signed-read seismic call tx (use_pq={use_pq})"
            );
        }
    }

    #[test]
    fn decode_2718_rejects_signed_read_create() {
        for use_pq in [false, true] {
            let encoded = encoded_seismic_tx(true, TxKind::Create, use_pq);
            assert!(
                SeismicFoundryTxEnvelope::decode_2718(&mut &encoded[..]).is_err(),
                "sanvil decoder must reject signed-read seismic create tx (use_pq={use_pq})"
            );
        }
    }

    #[test]
    fn decode_2718_accepts_non_signed_read_write() {
        for use_pq in [false, true] {
            let encoded =
                encoded_seismic_tx(false, TxKind::Call(Address::with_last_byte(1)), use_pq);
            SeismicFoundryTxEnvelope::decode_2718(&mut &encoded[..])
                .expect("non-signed-read seismic write must decode");
        }
    }
}
