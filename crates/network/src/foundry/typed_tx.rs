//! Seismic Foundry typed transaction, meant to mimic AnyTypedTransaction
use alloy_consensus::TypedTransaction;
use alloy_network::{AnyTypedTransaction, UnknownTypedTransaction};
use seismic_alloy_consensus::{SeismicTypedTransaction, TxSeismic};

use crate::foundry::envelope::SeismicFoundryTxEnvelope;

/// Unsigned transaction type for a catch-all network.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum SeismicFoundryTypedTransaction {
    /// An Ethereum transaction.
    Ethereum(TypedTransaction),
    /// A transaction with unknown type.
    Unknown(UnknownTypedTransaction),
    /// A Seismic transaction.
    Seismic(TxSeismic),
}

impl From<SeismicTypedTransaction> for SeismicFoundryTypedTransaction {
    fn from(tx: SeismicTypedTransaction) -> Self {
        match tx {
            SeismicTypedTransaction::Seismic(tx) => Self::Seismic(tx),
            SeismicTypedTransaction::Legacy(tx) => Self::Ethereum(TypedTransaction::Legacy(tx)),
            SeismicTypedTransaction::Eip2930(tx) => Self::Ethereum(TypedTransaction::Eip2930(tx)),
            SeismicTypedTransaction::Eip1559(tx) => Self::Ethereum(TypedTransaction::Eip1559(tx)),
            SeismicTypedTransaction::Eip4844(tx) => {
                Self::Ethereum(TypedTransaction::Eip4844(tx.into()))
            }
            SeismicTypedTransaction::Eip7702(tx) => Self::Ethereum(TypedTransaction::Eip7702(tx)),
        }
    }
}

impl From<SeismicFoundryTxEnvelope> for SeismicFoundryTypedTransaction {
    fn from(envelope: SeismicFoundryTxEnvelope) -> Self {
        if let SeismicFoundryTxEnvelope::Seismic(tx) = envelope {
            SeismicTypedTransaction::from(tx).into()
        } else {
            let any_typed: AnyTypedTransaction =
                envelope.to_any_tx_envelope().expect("non-Seismic variant").into();
            match any_typed {
                AnyTypedTransaction::Ethereum(tx) => Self::Ethereum(tx),
                AnyTypedTransaction::Unknown(tx) => Self::Unknown(tx),
            }
        }
    }
}
