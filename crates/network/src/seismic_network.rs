//! A trait for networks that support seismic elements.
use crate::{foundry::SeismicFoundry, reth::SeismicReth, wallet::SeismicWallet};
use alloy_consensus::{SignableTransaction, Transaction, TypedTransaction};
use alloy_network::{Network, TransactionBuilder};
use alloy_primitives::{Address, Bytes, Signature};
use alloy_provider::fillers::RecommendedFillers;
use alloy_rpc_types_eth::TransactionInput;
use seismic_alloy_consensus::{
    InputDecryptionElements, InputDecryptionElementsError, SeismicSignature, SeismicSignedTx,
    SeismicTxEnvelope, TxSeismicElements, TypedDataRequest, SEISMIC_TX_TYPE_ID,
};

/// A trait for networks that support seismic elements.
#[async_trait::async_trait]
pub trait SeismicNetwork: Network + RecommendedFillers + Send + Sync
where
    Self::UnsignedTx: Send + Sync,
{
    /// Set the seismic elements in the transaction request.
    fn set_seismic_elements(
        req: &mut Self::TransactionRequest,
        seismic_elements: TxSeismicElements,
    );
    /// Get the seismic elements from the transaction request.
    fn get_seismic_elements(req: &Self::TransactionRequest) -> Option<TxSeismicElements>;
    /// Get the request input from the transaction request.
    fn get_request_input(req: &Self::TransactionRequest) -> Option<&Bytes>;
    /// Get the envelope input from the transaction envelope.
    fn get_envelope_input(req: &Self::TxEnvelope) -> &Bytes;
    /// Set the input in the transaction envelope.
    fn set_request_input(
        req: &mut Self::TransactionRequest,
        input: Bytes,
    ) -> Result<(), InputDecryptionElementsError>;
    /// Set the input in the transaction request.
    fn set_envelope_input(
        req: &mut Self::TxEnvelope,
        input: Bytes,
    ) -> Result<(), InputDecryptionElementsError>;
    /// Sign a transaction from the given sender and transaction.
    async fn sign_transaction_from(
        wallet: &SeismicWallet<Self>,
        sender: Address,
        tx: Self::UnsignedTx,
    ) -> Result<Self::TxEnvelope, alloy_signer::Error>;
    /// True if the transaction type is a seismic transaction.
    fn is_seismic_tx_type(ty: Self::TxType) -> bool;

    /// Extract metadata from a seismic envelope for decryption.
    /// Returns None if the envelope is not a seismic transaction.
    fn extract_seismic_metadata(
        envelope: &Self::TxEnvelope,
    ) -> Option<seismic_alloy_consensus::TxSeismicMetadata>;

    /// Convert an EIP-712 signed seismic envelope to a [`TypedDataRequest`].
    /// Returns None for envelopes that must travel as bytes, including EIP-712 transactions
    /// with authorization tuples. Typed data commits only to their hash.
    fn to_typed_data_request(envelope: &Self::TxEnvelope) -> Option<TypedDataRequest>;
}

fn require_ecdsa(sig: SeismicSignature, tx_name: &str) -> Result<Signature, alloy_signer::Error> {
    match sig {
        SeismicSignature::Ecdsa(ecdsa) => Ok(ecdsa),
        SeismicSignature::MlDsa65(_) => Err(alloy_signer::Error::other(format!(
            "post-quantum ML-DSA-65 signer cannot sign {tx_name} transactions"
        ))),
    }
}

#[async_trait::async_trait]
impl SeismicNetwork for SeismicReth {
    fn set_seismic_elements(
        req: &mut Self::TransactionRequest,
        seismic_elements: TxSeismicElements,
    ) {
        req.set_seismic_elements(seismic_elements);
    }
    fn get_seismic_elements(req: &Self::TransactionRequest) -> Option<TxSeismicElements> {
        req.seismic_elements.clone()
    }
    fn get_request_input(req: &Self::TransactionRequest) -> Option<&Bytes> {
        req.inner.input.input()
    }
    fn get_envelope_input(req: &Self::TxEnvelope) -> &Bytes {
        req.input()
    }
    fn set_request_input(
        req: &mut Self::TransactionRequest,
        input: Bytes,
    ) -> Result<(), InputDecryptionElementsError> {
        req.inner.input = TransactionInput::new(input);
        Ok(())
    }
    fn set_envelope_input(
        req: &mut Self::TxEnvelope,
        input: Bytes,
    ) -> Result<(), InputDecryptionElementsError> {
        req.set_input(input)
    }
    async fn sign_transaction_from(
        wallet: &SeismicWallet<Self>,
        sender: Address,
        tx: Self::UnsignedTx,
    ) -> Result<Self::TxEnvelope, alloy_signer::Error> {
        match tx {
            Self::UnsignedTx::Legacy(mut t) => {
                let sig =
                    require_ecdsa(wallet.sign_transaction_inner(sender, &mut t).await?, "Legacy")?;
                Ok(SignableTransaction::<Signature>::into_signed(t, sig).into())
            }
            Self::UnsignedTx::Eip2930(mut t) => {
                let sig = wallet.sign_transaction_inner(sender, &mut t).await?;
                Ok(SignableTransaction::<SeismicSignature>::into_signed(t, sig).into())
            }
            Self::UnsignedTx::Eip1559(mut t) => {
                let sig = wallet.sign_transaction_inner(sender, &mut t).await?;
                Ok(SignableTransaction::<SeismicSignature>::into_signed(t, sig).into())
            }
            Self::UnsignedTx::Eip4844(mut t) => {
                let sig = require_ecdsa(
                    wallet.sign_transaction_inner(sender, &mut t).await?,
                    "EIP-4844",
                )?;
                Ok(SignableTransaction::<Signature>::into_signed(t, sig).into())
            }
            Self::UnsignedTx::Eip7702(mut t) => {
                let sig = require_ecdsa(
                    wallet.sign_transaction_inner(sender, &mut t).await?,
                    "EIP-7702",
                )?;
                Ok(SignableTransaction::<Signature>::into_signed(t, sig).into())
            }
            Self::UnsignedTx::Seismic(mut t) => {
                let sig = wallet.sign_transaction_inner(sender, &mut t).await?;
                if sig.is_pq() && !t.authorization_list.is_empty() {
                    return Err(alloy_signer::Error::other(
                        "post-quantum ML-DSA-65 signer cannot sign a Seismic transaction with a non-empty authorization list",
                    ));
                }
                Ok(SignableTransaction::<SeismicSignature>::into_signed(t, sig).into())
            }
        }
    }

    fn is_seismic_tx_type(ty: Self::TxType) -> bool {
        match ty {
            Self::TxType::Seismic => true,
            _ => false,
        }
    }

    fn extract_seismic_metadata(
        envelope: &Self::TxEnvelope,
    ) -> Option<seismic_alloy_consensus::TxSeismicMetadata> {
        match envelope {
            SeismicTxEnvelope::Seismic(signed_tx) => {
                let sender = SeismicSignedTx::recover_signer(signed_tx).ok()?;
                Some(signed_tx.tx().tx_metadata(sender))
            }
            _ => None,
        }
    }

    fn to_typed_data_request(envelope: &Self::TxEnvelope) -> Option<TypedDataRequest> {
        match envelope {
            SeismicTxEnvelope::Seismic(signed_tx)
                if signed_tx.tx().is_eip712() && signed_tx.tx().authorization_list.is_empty() =>
            {
                Some(signed_tx.clone().into())
            }
            _ => None,
        }
    }
}

#[async_trait::async_trait]
impl SeismicNetwork for SeismicFoundry {
    fn set_seismic_elements(
        req: &mut Self::TransactionRequest,
        seismic_elements: TxSeismicElements,
    ) {
        req.set_seismic_elements(seismic_elements);
    }
    fn get_seismic_elements(req: &Self::TransactionRequest) -> Option<TxSeismicElements> {
        req.seismic_elements.clone()
    }
    fn get_request_input(req: &Self::TransactionRequest) -> Option<&Bytes> {
        req.input()
    }
    fn get_envelope_input(req: &Self::TxEnvelope) -> &Bytes {
        req.input()
    }
    fn set_request_input(
        req: &mut Self::TransactionRequest,
        input: Bytes,
    ) -> Result<(), InputDecryptionElementsError> {
        InputDecryptionElements::set_input(req, input)
    }
    fn set_envelope_input(
        req: &mut Self::TxEnvelope,
        input: Bytes,
    ) -> Result<(), InputDecryptionElementsError> {
        InputDecryptionElements::set_input(req, input)
    }
    async fn sign_transaction_from(
        wallet: &SeismicWallet<Self>,
        sender: Address,
        tx: Self::UnsignedTx,
    ) -> Result<Self::TxEnvelope, alloy_signer::Error> {
        match tx {
            Self::UnsignedTx::Ethereum(t) => {
                let signed: SeismicTxEnvelope = match t {
                    TypedTransaction::Legacy(mut t) => {
                        let sig = require_ecdsa(
                            wallet.sign_transaction_inner(sender, &mut t).await?,
                            "Legacy",
                        )?;
                        SignableTransaction::<Signature>::into_signed(t, sig).into()
                    }
                    TypedTransaction::Eip2930(mut t) => {
                        let sig = wallet.sign_transaction_inner(sender, &mut t).await?;
                        SignableTransaction::<SeismicSignature>::into_signed(t, sig).into()
                    }
                    TypedTransaction::Eip1559(mut t) => {
                        let sig = wallet.sign_transaction_inner(sender, &mut t).await?;
                        SignableTransaction::<SeismicSignature>::into_signed(t, sig).into()
                    }
                    TypedTransaction::Eip4844(mut t) => {
                        let sig = require_ecdsa(
                            wallet.sign_transaction_inner(sender, &mut t).await?,
                            "EIP-4844",
                        )?;
                        SeismicTxEnvelope::Eip4844(
                            SignableTransaction::<Signature>::into_signed(t, sig).map(Into::into),
                        )
                    }
                    TypedTransaction::Eip7702(mut t) => {
                        let sig = require_ecdsa(
                            wallet.sign_transaction_inner(sender, &mut t).await?,
                            "EIP-7702",
                        )?;
                        SignableTransaction::<Signature>::into_signed(t, sig).into()
                    }
                };
                Ok(signed.into())
            }
            Self::UnsignedTx::Unknown(_) => {
                Err(alloy_signer::Error::other("Cannot sign unknown transaction type"))
            }
            Self::UnsignedTx::Seismic(mut t) => {
                let sig = wallet.sign_transaction_inner(sender, &mut t).await?;
                if sig.is_pq() && !t.authorization_list.is_empty() {
                    return Err(alloy_signer::Error::other(
                        "post-quantum ML-DSA-65 signer cannot sign a Seismic transaction with a non-empty authorization list",
                    ));
                }
                Ok(SignableTransaction::<SeismicSignature>::into_signed(t, sig).into())
            }
        }
    }

    fn is_seismic_tx_type(ty: Self::TxType) -> bool {
        match ty.0 {
            SEISMIC_TX_TYPE_ID => true,
            _ => false,
        }
    }

    fn extract_seismic_metadata(
        envelope: &Self::TxEnvelope,
    ) -> Option<seismic_alloy_consensus::TxSeismicMetadata> {
        use crate::foundry::envelope::SeismicFoundryTxEnvelope;
        match envelope {
            SeismicFoundryTxEnvelope::Seismic(envelope) => {
                SeismicReth::extract_seismic_metadata(envelope)
            }
            _ => None,
        }
    }

    fn to_typed_data_request(envelope: &Self::TxEnvelope) -> Option<TypedDataRequest> {
        use crate::foundry::envelope::SeismicFoundryTxEnvelope;
        match envelope {
            SeismicFoundryTxEnvelope::Seismic(envelope) => {
                SeismicReth::to_typed_data_request(envelope)
            }
            _ => None,
        }
    }
}
