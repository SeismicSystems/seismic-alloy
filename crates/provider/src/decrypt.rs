//! Response decryption layer for Seismic signed providers.
//!
//! This module provides [`ResponseDecryptProvider`], a single wrapper that holds
//! the calldata encryption needed for response decryption. It sits on top of a
//! [`FillProvider`] and is the only layer between user code and alloy's provider
//! stack.
use alloy_network::{eip2718::Encodable2718, TransactionBuilder};
use alloy_primitives::Bytes;
use alloy_provider::{
    fillers::{FillProvider, TxFiller},
    PendingTransactionBuilder, Provider, ProviderLayer, RootProvider, SendableTx,
};
use alloy_transport::TransportResult;
use seismic_alloy_consensus::InputDecryptionElements;

use crate::SeismicProviderError;
use seismic_alloy_network::{fillers::CalldataEncryption, seismic_network::SeismicNetwork};
use seismic_alloy_rpc_types::SeismicTransactionRequest;
use seismic_crypto::pq::SharedSecret;

use crate::{SeismicProviderExt, SignedProviderExt};

/// Provider wrapper that adds response decryption for shielded reads.
///
/// This is the only Seismic-specific provider wrapper. It holds the secret
/// encapsulated to the TEE public key at provider creation. If the node's key
/// admitted none, signed reads fail before anything is sent (see
/// [`CalldataEncryption`]) and everything else is delegated as usual.
///
/// For unsigned providers (no decryption needed), use a bare `FillProvider` —
/// no wrapper required.
#[derive(Debug, Clone)]
pub struct ResponseDecryptProvider<N, P> {
    inner: P,
    encryption: CalldataEncryption,
    _network: std::marker::PhantomData<N>,
}

impl<N, P> ResponseDecryptProvider<N, P> {
    /// Create a new response-decrypting provider.
    pub const fn new(inner: P, encryption: CalldataEncryption) -> Self {
        Self { inner, encryption, _network: std::marker::PhantomData }
    }
}

// ---------------------------------------------------------------------------
// Provider impl — delegates everything to inner
// ---------------------------------------------------------------------------

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl<N: SeismicNetwork, P> Provider<N> for ResponseDecryptProvider<N, P>
where
    N::UnsignedTx: Send + Sync,
    N::TransactionRequest: From<SeismicTransactionRequest>,
    P: Provider<N>,
{
    fn root(&self) -> &RootProvider<N> {
        self.inner.root()
    }

    async fn send_transaction_internal(
        &self,
        tx: SendableTx<N>,
    ) -> TransportResult<PendingTransactionBuilder<N>> {
        self.inner.send_transaction_internal(tx).await
    }
}

// ---------------------------------------------------------------------------
// SeismicProviderExt impl — inherits defaults (transparent_call, etc.)
// ---------------------------------------------------------------------------

impl<N, F, P> SeismicProviderExt<N> for ResponseDecryptProvider<N, FillProvider<F, P, N>>
where
    N: SeismicNetwork,
    N::TransactionRequest: From<SeismicTransactionRequest>,
    N::UnsignedTx: Send + Sync,
    F: TxFiller<N>,
    P: Provider<N>,
{
}

// ---------------------------------------------------------------------------
// SignedProviderExt impl — fills, sends, and decrypts
// ---------------------------------------------------------------------------

/// Helper: decrypt a response using seismic metadata and the shared secret.
fn decrypt_response(
    output: &Bytes,
    metadata: &seismic_alloy_consensus::TxSeismicMetadata,
    shared_secret: &SharedSecret,
) -> TransportResult<Bytes> {
    metadata
        .seismic_elements
        .client_decrypt(output, shared_secret, metadata)
        .map_err(|e| SeismicProviderError::Decryption(format!("{e:?}")).into_transport())
}

/// Helper: send a filled seismic tx as an eth_call RPC (no decryption).
async fn raw_seismic_call<N: SeismicNetwork>(
    root: &alloy_provider::RootProvider<N>,
    tx: SendableTx<N>,
) -> TransportResult<Bytes>
where
    N::UnsignedTx: Send + Sync,
{
    match tx {
        SendableTx::Builder(builder) => {
            let output: Bytes = root.client().request("eth_call", (builder,)).await?;
            Ok(output)
        }
        SendableTx::Envelope(envelope) => {
            if let Some(typed_data_req) = N::to_typed_data_request(&envelope) {
                let output: Bytes = root.client().request("eth_call", (typed_data_req,)).await?;
                Ok(output)
            } else {
                let encoded_tx = envelope.encoded_2718();
                let output = root.client().request("eth_call", (encoded_tx,)).await?;
                Ok(output)
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl<N, F, P> SignedProviderExt<N> for ResponseDecryptProvider<N, FillProvider<F, P, N>>
where
    N: SeismicNetwork,
    N::TransactionRequest: AsRef<SeismicTransactionRequest>
        + AsMut<SeismicTransactionRequest>
        + From<SeismicTransactionRequest>
        + InputDecryptionElements,
    N::UnsignedTx: Send + Sync,
    F: TxFiller<N>,
    P: Provider<N>,
{
    async fn seismic_call_raw(&self, tx: SendableTx<N>) -> TransportResult<Bytes> {
        match tx {
            SendableTx::Builder(builder) => {
                // Check if this is a seismic transaction
                let seismic_req: &SeismicTransactionRequest = builder.as_ref();
                if !seismic_req.is_seismic() {
                    // Not seismic, just pass through as a standard eth_call
                    return self.call(builder).await;
                }

                // The response could not be decrypted, so do not send the read at all
                let (_, shared_secret) = self.encryption.keys()?;

                // Mark as signed_read before filling
                let modified_req = seismic_req.clone().with_signed_read();
                let modified_builder: N::TransactionRequest = modified_req.into();

                // Fill the transaction (wallet, nonce, chain_id, seismic elements, gas)
                let filled_tx = self.inner.fill(modified_builder).await?;

                // Extract metadata for decryption
                let metadata = match &filled_tx {
                    SendableTx::Builder(filled_builder) => {
                        let sender = filled_builder
                            .from()
                            .ok_or_else(|| SeismicProviderError::MissingSender.into_transport())?;
                        filled_builder.metadata(sender).map_err(|e| {
                            SeismicProviderError::MetadataCreation(format!("{e:?}"))
                                .into_transport()
                        })?
                    }
                    SendableTx::Envelope(envelope) => N::extract_seismic_metadata(envelope)
                        .ok_or_else(|| SeismicProviderError::NotSeismicEnvelope.into_transport())?,
                };

                // Send the RPC call (without decryption)
                let output = raw_seismic_call(self.inner.root(), filled_tx).await?;

                // Decrypt the response
                decrypt_response(&output, &metadata, shared_secret)
            }
            SendableTx::Envelope(envelope) => {
                // Envelope passed directly — try to extract seismic metadata
                if let Some(metadata) = N::extract_seismic_metadata(&envelope) {
                    let (_, shared_secret) = self.encryption.keys()?;
                    let output =
                        raw_seismic_call(self.inner.root(), SendableTx::Envelope(envelope)).await?;
                    decrypt_response(&output, &metadata, shared_secret)
                } else {
                    // Not a seismic envelope, pass through
                    raw_seismic_call(self.inner.root(), SendableTx::Envelope(envelope)).await
                }
            }
        }
    }

    async fn eip712_send(
        &self,
        tx: SendableTx<N>,
    ) -> TransportResult<PendingTransactionBuilder<N>> {
        // Fill the transaction (wallet, nonce, chain_id, seismic elements, gas, sign)
        let filled = match tx {
            SendableTx::Builder(builder) => self.inner.fill(builder).await?,
            envelope => envelope,
        };

        // Extract TypedDataRequest from the signed envelope
        match filled {
            SendableTx::Envelope(ref envelope) => {
                if let Some(request) = N::to_typed_data_request(envelope) {
                    let hash = self.client().request("eth_sendRawTransaction", (request,)).await?;
                    Ok(PendingTransactionBuilder::new(self.root().clone(), hash))
                } else if N::extract_seismic_metadata(envelope)
                    .is_some_and(|metadata| metadata.seismic_elements.message_version >= 2)
                {
                    // Typed data commits to the list hash; raw bytes also carry the tuples.
                    self.send_raw_transaction(&envelope.encoded_2718()).await
                } else {
                    Err(SeismicProviderError::Eip712NotSeismicEnvelope.into_transport())
                }
            }
            SendableTx::Builder(_) => Err(SeismicProviderError::Eip712GotBuilder.into_transport()),
        }
    }
}

// ---------------------------------------------------------------------------
// ProviderLayer impl — for use with ProviderBuilder
// ---------------------------------------------------------------------------

/// Layer that wraps a provider with [`ResponseDecryptProvider`].
#[derive(Debug, Clone)]
pub struct ResponseDecryptLayer {
    encryption: CalldataEncryption,
}

impl ResponseDecryptLayer {
    /// Create a new response decrypt layer.
    pub const fn new(encryption: CalldataEncryption) -> Self {
        Self { encryption }
    }
}

impl<N: SeismicNetwork, P> ProviderLayer<P, N> for ResponseDecryptLayer
where
    N::UnsignedTx: Send + Sync,
    N::TransactionRequest: From<SeismicTransactionRequest>,
    P: Provider<N>,
{
    type Provider = ResponseDecryptProvider<N, P>;

    fn layer(&self, inner: P) -> Self::Provider {
        ResponseDecryptProvider::new(inner, self.encryption.clone())
    }
}
