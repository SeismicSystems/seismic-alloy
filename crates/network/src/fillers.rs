//! Custom fillers for the Seismic provider
//!
//! Normally fillers go in alloy-provider, but we need to put them here because
//! we need it to impl RecommendedFillers for the [`Seismic`] network.

#[path = "signed_estimate.rs"]
mod signed_estimate;

pub use signed_estimate::gas_limit_from_twin_estimate;
#[doc(hidden)]
pub use signed_estimate::SignedEstimate;

use crate::{seismic_network::SeismicNetwork, wallet::SeismicWallet};
use alloy_consensus::BlockHeader;
use alloy_network::{BlockResponse, Network, TransactionBuilder};
use alloy_network_primitives::HeaderResponse;
use alloy_primitives::Bytes;
use alloy_provider::{
    fillers::{FillerControlFlow, GasFillable, TxFiller},
    utils::Eip1559Estimation,
    Provider, SendableTx,
};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::BlockNumberOrTag;
use alloy_transport::{TransportErrorKind, TransportResult};
use seismic_alloy_consensus::{InputDecryptionElements, TxSeismicElements};
use seismic_alloy_rpc_types::SeismicTransactionRequest;
use seismic_crypto::{
    pq::{Kem, SharedSecret, TxKem},
    AesKeyDomain,
};
use signed_estimate::{estimate_with_signed_twin, needs_access_list};
use zeroize::Zeroizing;

pub use alloy_provider::fillers::GasFiller;

/// Helper function to fetch TEE public key from a provider
/// This is used when the filler doesn't have a cached TEE pubkey
pub async fn fetch_tee_pubkey<N, P>(provider: &P) -> TransportResult<Bytes>
where
    N: Network,
    P: Provider<N> + ?Sized,
{
    provider.root().client().request_noparams("seismic_getTeePublicKey").await
}

/// A provider's calldata encryption: the secret it encapsulated to the node's TEE public key
/// (once, at provider creation) and the encapsulated key every shielded transaction carries, or
/// the reason the node's key admits neither.
///
/// A node that predates ML-KEM-768 calldata encryption serves a TEE key of another scheme, which
/// nothing can be encapsulated to. A provider for such a node is still built: transparent
/// requests need no encryption and are unaffected, while a shielded transaction, a signed read
/// and the decryption of a response fail with that reason. Nothing falls back to another scheme.
#[derive(Clone, Debug)]
pub struct CalldataEncryption(Result<(Bytes, SharedSecret), String>);

impl CalldataEncryption {
    /// Encapsulates a fresh secret to `tee_pubkey`.
    pub fn for_tee_pubkey(tee_pubkey: &[u8]) -> Self {
        Self(TxSeismicElements::encapsulate(tee_pubkey).map_err(|e| {
            if tee_pubkey.len() == TxKem::ENCAPSULATION_KEY_LEN {
                format!("node TEE key is not a valid ML-KEM-768 encapsulation key: {e}")
            } else {
                format!(
                    "node is not ML-KEM-768 enabled (got {}-byte TEE key, expected {})",
                    tee_pubkey.len(),
                    TxKem::ENCAPSULATION_KEY_LEN
                )
            }
        }))
    }

    /// The encapsulated key and the secret it encapsulates, or an error saying why the node's
    /// TEE key could not be encapsulated to.
    pub fn keys(&self) -> TransportResult<(&Bytes, &SharedSecret)> {
        match &self.0 {
            Ok((encapsulated_key, shared_secret)) => Ok((encapsulated_key, shared_secret)),
            Err(reason) => Err(TransportErrorKind::custom_str(&format!(
                "calldata encryption unavailable: {reason}"
            ))),
        }
    }

    /// Whether a secret was encapsulated to the node's TEE key.
    pub const fn is_available(&self) -> bool {
        self.0.is_ok()
    }

    // A caller can copy the public encapsulated key from an earlier transaction. Only a
    // valid AEAD tag binds this input to this request and to the provider's secret.
    fn filled_plaintext(&self, tx: &SeismicTransactionRequest) -> TransportResult<Option<Bytes>> {
        let (Some(elements), Ok((key, secret))) = (&tx.seismic_elements, &self.0) else {
            return Ok(None);
        };
        if elements.encapsulated_key != *key {
            return Ok(None);
        }
        let invalid = || {
            TransportErrorKind::custom_str(
                "input does not authenticate under the supplied encapsulated key",
            )
        };
        let metadata = tx.metadata(tx.inner.from.ok_or_else(invalid)?).map_err(|_| invalid())?;
        let ciphertext = tx.inner.input.input().ok_or_else(invalid)?;
        let plaintext = Zeroizing::new(
            secret
                .decrypt_aead(
                    AesKeyDomain::TxRequest,
                    ciphertext,
                    elements.get_enclave_nonce(),
                    &metadata.encode_as_aad(),
                )
                .map_err(|_| invalid())?,
        );
        Ok(Some(alloy_rlp::Bytes::from_owner(plaintext).into()))
    }
}

/// Gas filler for the Seismic provider. The node sanitizes `from` on all
/// unsigned `eth_estimateGas` requests to prevent caller-spoofing attacks
/// against msg.sender-gated private state. When a wallet is available, the
/// filler signs the tx before sending to `eth_estimateGas` so the node can
/// authenticate the sender. Without a wallet (RecommendedFillers default),
/// falls back to the standard unsigned GasFiller.
///
/// What is signed for the estimate is a signed-read twin of the write, encrypted to the node.
/// A node that predates ML-KEM-768 calldata encryption (see [`CalldataEncryption`]) cannot open
/// one: a transparent write is then signed and estimated as itself, and a shielded write has no
/// estimate.
#[derive(Clone, Debug)]
pub struct SeismicGasFiller<N: SeismicNetwork>
where
    N::UnsignedTx: Send + Sync,
{
    inner: GasFiller,
    rpc_url: Option<reqwest::Url>,
    wallet: Option<SeismicWallet<N>>,
    /// The encapsulated key and its secret, for re-encrypting the estimate twin's calldata under
    /// `signed_read = true`.
    encryption: Option<CalldataEncryption>,
}

impl<N: SeismicNetwork> Default for SeismicGasFiller<N>
where
    N::UnsignedTx: Send + Sync,
{
    fn default() -> Self {
        Self { inner: GasFiller::default(), rpc_url: None, wallet: None, encryption: None }
    }
}

impl<N: SeismicNetwork> SeismicGasFiller<N>
where
    N::UnsignedTx: Send + Sync,
{
    /// Create a new SeismicGasFiller with wallet for signed gas estimation.
    pub fn new(rpc_url: reqwest::Url, wallet: SeismicWallet<N>) -> Self {
        Self {
            inner: GasFiller::default(),
            rpc_url: Some(rpc_url),
            wallet: Some(wallet),
            encryption: None,
        }
    }

    /// Sign estimates on the same transport as the provider, including WebSocket or IPC.
    pub fn from_wallet(wallet: SeismicWallet<N>) -> Self {
        Self { wallet: Some(wallet), ..Self::default() }
    }

    /// Supply the encapsulated key and its secret, used to encrypt the signed-read twin sent to
    /// `eth_estimateGas`.
    pub fn with_encryption(mut self, encryption: CalldataEncryption) -> Self {
        self.encryption = Some(encryption);
        self
    }
}

impl<N: SeismicNetwork> TxFiller<N> for SeismicGasFiller<N>
where
    <N as Network>::TransactionRequest: AsRef<SeismicTransactionRequest>
        + AsMut<SeismicTransactionRequest>
        + InputDecryptionElements,
    <N as Network>::UnsignedTx: Send + Sync,
{
    type Fillable = (GasFillable, Option<SignedEstimate>);

    fn status(&self, tx: &<N as Network>::TransactionRequest) -> FillerControlFlow {
        if needs_access_list::<N>(self.wallet.as_ref(), tx) {
            return FillerControlFlow::Ready;
        }
        if self.wallet.is_some() {
            let request: &SeismicTransactionRequest = tx.as_ref();
            // With wallet: gas estimation is deferred to fill() where we can sign.
            let fees_ready = if uses_eip1559_fees(request) {
                tx.max_fee_per_gas().is_some() &&
                    tx.max_priority_fee_per_gas().is_some() &&
                    tx.gas_price().is_none()
            } else {
                tx.gas_price().is_some()
            };
            if tx.gas_limit().is_some() && fees_ready {
                return FillerControlFlow::Finished;
            }
            FillerControlFlow::Ready
        } else {
            <GasFiller as TxFiller<N>>::status(&self.inner, tx)
        }
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {}

    async fn prepare<P>(
        &self,
        provider: &P,
        tx: &<N as Network>::TransactionRequest,
    ) -> TransportResult<Self::Fillable>
    where
        P: Provider<N>,
    {
        if self.wallet.is_none() {
            return Ok((GasFiller::prepare(&self.inner, provider, tx).await?, None));
        }
        let request: &SeismicTransactionRequest = tx.as_ref();
        if request.is_seismic() && tx.to().is_none() {
            return Err(TransportErrorKind::custom_str(
                "Deploy contracts with a transparent transaction",
            )
            .into());
        }
        let (gas_limit, pending) = if let Some(limit) = tx.gas_limit() {
            (limit, None)
        } else {
            let client = match &self.rpc_url {
                Some(url) => RpcClient::builder().connect(url.as_str()).await?.into_inner(),
                None => provider.weak_client().upgrade().ok_or_else(|| {
                    TransportErrorKind::custom_str("RPC client dropped while estimating gas")
                })?,
            };
            let latest = provider
                .get_block_by_number(BlockNumberOrTag::Latest)
                .await?
                .ok_or_else(|| TransportErrorKind::custom_str("Failed to fetch latest block"))?;
            let header = latest.header();
            let filled_plaintext = match &self.encryption {
                Some(keys) => keys.filled_plaintext(request)?,
                None => None,
            };
            (
                header.gas_limit(),
                Some(SignedEstimate {
                    client,
                    plaintext: filled_plaintext
                        .or_else(|| N::get_request_input(tx).cloned())
                        .unwrap_or_default(),
                    block_hash: header.hash(),
                    block_number: header.number(),
                    base_fee: header.base_fee_per_gas().unwrap_or_default(),
                }),
            )
        };
        let fees = if uses_eip1559_fees(request) {
            let estimate = match (tx.max_fee_per_gas(), tx.max_priority_fee_per_gas()) {
                (Some(max_fee_per_gas), Some(max_priority_fee_per_gas)) => {
                    Eip1559Estimation { max_fee_per_gas, max_priority_fee_per_gas }
                }
                (max, tip) => {
                    let network = provider.estimate_eip1559_fees().await?;
                    let max_fee_per_gas =
                        max.unwrap_or(network.max_fee_per_gas.max(tip.unwrap_or_default()));
                    Eip1559Estimation {
                        max_fee_per_gas,
                        max_priority_fee_per_gas: tip
                            .unwrap_or(network.max_priority_fee_per_gas.min(max_fee_per_gas)),
                    }
                }
            };
            GasFillable::Eip1559 { gas_limit, estimate }
        } else {
            let gas_price = match tx.gas_price() {
                Some(price) => price,
                None => provider.get_gas_price().await?,
            };
            GasFillable::Legacy { gas_limit, gas_price }
        };
        Ok((fees, pending))
    }

    async fn fill(
        &self,
        fillable: Self::Fillable,
        mut tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        let (mut fees, pending) = fillable;

        if let Some(builder) = tx.as_mut_builder() {
            if needs_access_list::<N>(self.wallet.as_ref(), builder) {
                builder.as_mut().inner.access_list = Some(Default::default());
            }
            if matches!(fees, GasFillable::Eip1559 { .. }) {
                builder.as_mut().inner.gas_price = None;
            }
        }

        if let Some(pending) = pending {
            estimate_with_signed_twin(
                pending,
                &mut fees,
                self.wallet.as_ref(),
                self.encryption.as_ref(),
                &tx,
            )
            .await?;
        }
        GasFiller::fill(&self.inner, fees, tx).await
    }
}

/// Whether `request` builds with EIP-1559 dynamic fees (`max_fee_per_gas` and
/// `max_priority_fee_per_gas`) rather than legacy `gas_price`.
fn uses_eip1559_fees(request: &SeismicTransactionRequest) -> bool {
    if request.is_seismic() || matches!(request.inner.transaction_type, Some(0 | 1)) {
        return false;
    }
    matches!(
        request.preferred_type(),
        seismic_alloy_consensus::SeismicTxType::Eip4844 |
            seismic_alloy_consensus::SeismicTxType::Eip7702
    ) || matches!(request.inner.transaction_type, Some(2..=4)) ||
        request.inner.max_fee_per_gas.is_some() ||
        request.inner.max_priority_fee_per_gas.is_some()
}

/// Default number of blocks to add to current block for transaction expiration
pub const BLOCKS_WINDOW: u64 = 100;

/// Generates seismic elements and encrypts transaction input.
/// Encapsulates one secret to the TEE public key that is reused for all transactions.
/// This combines element generation and encryption into a single filler
/// to avoid the complexity of sharing provider state between separate fillers.
#[derive(Clone, Debug)]
pub struct SeismicElementsFiller {
    /// The secret encapsulated to the TEE public key at provider creation and its encapsulated
    /// key, which every transaction carries
    encryption: CalldataEncryption,
    /// Custom blocks window for transaction expiration (overrides BLOCKS_WINDOW)
    blocks_window: Option<u64>,
    /// Whether seismic calls should be marked as signed_read (true for signed providers)
    signed_read: bool,
}

impl SeismicElementsFiller {
    /// Create by encapsulating a fresh secret to the TEE pubkey (signed_read defaults to false).
    ///
    /// If `tee_pubkey` is not a key a secret can be encapsulated to, the filler is still created:
    /// it leaves transparent requests alone and fails seismic ones, see [`CalldataEncryption`].
    pub fn with_tee_pubkey(tee_pubkey: &[u8]) -> Self {
        Self {
            encryption: CalldataEncryption::for_tee_pubkey(tee_pubkey),
            blocks_window: None,
            signed_read: false,
        }
    }

    /// Set whether seismic calls should be marked as signed_read
    pub fn with_signed_read(mut self, signed_read: bool) -> Self {
        self.signed_read = signed_read;
        self
    }

    /// Set a custom blocks window for transaction expiration
    pub fn with_blocks_window(mut self, blocks_window: u64) -> Self {
        self.blocks_window = Some(blocks_window);
        self
    }

    /// Get the encapsulated key every transaction carries and the shared secret for response
    /// decryption
    pub const fn encryption(&self) -> &CalldataEncryption {
        &self.encryption
    }
}

impl<N: SeismicNetwork> TxFiller<N> for SeismicElementsFiller
where
    N::TransactionRequest: AsRef<SeismicTransactionRequest>
        + AsMut<SeismicTransactionRequest>
        + InputDecryptionElements,
    N::UnsignedTx: Send + Sync,
{
    // Fillable contains: Some((elements, plaintext)) for fill() to encrypt
    type Fillable = Option<(TxSeismicElements, alloy_primitives::Bytes)>;

    fn status(&self, tx: &N::TransactionRequest) -> FillerControlFlow {
        let seismic_tx: &SeismicTransactionRequest = tx.as_ref();

        // Validate consistency first
        if let Err(_e) = seismic_tx.validate_seismic_consistency() {
            // Return ready so we can error in prepare()
            return FillerControlFlow::Ready;
        }

        // Check if this is a seismic transaction that needs encryption
        if seismic_tx.is_seismic() {
            // Seismic transactions cannot be CREATE transactions
            if tx.to().is_none() {
                // Return ready so we can error in prepare()
                return FillerControlFlow::Ready;
            }

            if matches!(self.encryption.filled_plaintext(seismic_tx), Ok(Some(_))) {
                FillerControlFlow::Finished
            } else {
                FillerControlFlow::Ready
            }
        } else {
            FillerControlFlow::Finished
        }
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {
        // All seismic element generation and encryption happens in prepare()
    }

    async fn prepare<P>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<Self::Fillable>
    where
        P: Provider<N>,
    {
        let seismic_tx: &SeismicTransactionRequest = tx.as_ref();

        // Validate consistency
        seismic_tx.validate_seismic_consistency().map_err(|e| TransportErrorKind::custom_str(e))?;

        // If encryption already happened (our encapsulated key is set), we're done
        if seismic_tx.is_seismic() && self.encryption.filled_plaintext(seismic_tx)?.is_some() {
            return Ok(None);
        }

        // Only Seismic transactions carry encryption metadata.
        if !seismic_tx.is_seismic() {
            return Ok(None);
        }

        // Seismic transactions cannot be CREATE transactions
        if tx.to().is_none() {
            return Err(TransportErrorKind::custom_str(
                "Cannot encrypt calldata for CREATE transactions. Seismic transactions must have a `to` address."
            ).into());
        }

        // Empty-input reads still need a real response key and freshness metadata.
        let plaintext = N::get_request_input(tx).cloned().unwrap_or_default();

        let (encapsulated_key, _) = self.encryption.keys()?;

        // Extract user-provided overrides from partial elements (if any)
        let partial = seismic_tx.seismic_elements.as_ref();
        let user_recent_block_hash = partial.map(|e| e.recent_block_hash).filter(|h| !h.is_zero());
        let user_encryption_nonce =
            partial.map(|e| e.encryption_nonce).filter(|n| *n != alloy_primitives::Uint::ZERO);
        let user_expires_at = partial.map(|e| e.expires_at_block).filter(|&b| b > 0);
        let signed_read = partial.map_or(self.signed_read, |e| e.signed_read);
        let message_version = partial.map(|e| e.message_version).filter(|&v| v > 0).unwrap_or(0);

        // Fetch block info only if we need recent_block_hash or expires_at_block
        let (recent_block_hash, latest_block) =
            if user_recent_block_hash.is_some() && user_expires_at.is_some() {
                // User provided both — skip the RPC call entirely
                (user_recent_block_hash.unwrap(), 0)
            } else {
                let block = provider
                    .get_block_by_number(BlockNumberOrTag::Latest)
                    .await
                    .map_err(|_| TransportErrorKind::custom_str("Failed to fetch recent block"))?
                    .ok_or_else(|| TransportErrorKind::custom_str("Block not found"))?;
                let header = block.header();
                (user_recent_block_hash.unwrap_or_else(|| header.hash()), header.number())
            };

        let expires_at_block = user_expires_at.unwrap_or_else(|| {
            let window = self.blocks_window.unwrap_or(BLOCKS_WINDOW);
            latest_block.saturating_add(window)
        });

        let encryption_nonce =
            user_encryption_nonce.unwrap_or_else(TxSeismicElements::get_rand_encryption_nonce);

        // Create seismic elements (without full metadata yet, will encrypt in fill())
        let elements = TxSeismicElements::default()
            .with_encapsulated_key(encapsulated_key.clone())
            .with_encryption_nonce(encryption_nonce)
            .with_message_version(message_version)
            .with_recent_block_hash(recent_block_hash)
            .with_expires_at_block(expires_at_block)
            .with_signed_read(signed_read);

        // Return data needed for encryption in fill() (when nonce will be available)
        Ok(Some((elements, plaintext)))
    }

    async fn fill(
        &self,
        fillable: Self::Fillable,
        mut tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        // If None, no encryption needed
        let Some((elements, plaintext)) = fillable else {
            return Ok(tx);
        };

        // Apply the elements and encrypt with metadata (nonce is now available)
        if let Some(builder) = tx.as_mut_builder() {
            let seismic_builder: &mut SeismicTransactionRequest = builder.as_mut();

            // Set seismic elements first
            seismic_builder.set_seismic_elements(elements);

            // Now create metadata with sender (nonce and chain_id are now set by other fillers)
            let sender = builder.from().ok_or_else(|| {
                TransportErrorKind::custom_str(
                    "Sender address required for seismic transaction encryption",
                )
            })?;

            let metadata = builder.metadata(sender).map_err(|e| {
                TransportErrorKind::custom_str(&format!("Error creating metadata: {:?}", e))
            })?;

            // Encrypt using metadata.client_encrypt()
            let (_, shared_secret) = self.encryption.keys()?;
            let encrypted = metadata.client_encrypt(&plaintext, shared_secret).map_err(|e| {
                TransportErrorKind::custom_str(&format!("Error encrypting input: {:?}", e))
            })?;

            // Set encrypted input
            N::set_request_input(builder, encrypted)
                .map_err(|_| TransportErrorKind::custom_str("Error setting encrypted input"))?;
        }
        Ok(tx)
    }
}

#[cfg(test)]
#[path = "fillers_tests.rs"]
mod tests;
