//! Custom fillers for the Seismic provider
//!
//! Normally fillers go in alloy-provider, but we need to put them here because
//! we need it to impl RecommendedFillers for the [`Seismic`] network.

use crate::{seismic_network::SeismicNetwork, wallet::SeismicWallet};
use alloy_consensus::BlockHeader;
use alloy_network::{eip2718::Encodable2718, BlockResponse, Network, TransactionBuilder};
use alloy_network_primitives::HeaderResponse;
use alloy_primitives::{Bytes, U256};
use alloy_provider::{
    fillers::{FillerControlFlow, GasFillable, TxFiller},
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
}

/// Gas filler for the Seismic provider. The node sanitizes `from` on all
/// unsigned `eth_estimateGas` requests to prevent caller-spoofing attacks
/// against msg.sender-gated private state. When a wallet is available, the
/// filler signs the tx before sending to `eth_estimateGas` so the node can
/// authenticate the sender. Without a wallet (RecommendedFillers default),
/// falls back to the standard unsigned GasFiller.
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
    // (Option<GasFillable>, Option<(u128, u64, RpcClient)>)
    // First: gas values already determined (no estimation needed)
    // Second: (gas_price, block_gas_limit, rpc_client) for signed estimation in fill()
    type Fillable = (Option<GasFillable>, Option<(u128, u64, RpcClient, Option<Bytes>)>);

    fn status(&self, tx: &<N as Network>::TransactionRequest) -> FillerControlFlow {
        if self.wallet.is_some() {
            // With wallet: treat all txs as legacy for status purposes.
            // Gas estimation is deferred to fill() where we can sign.
            if tx.gas_price().is_some() && tx.gas_limit().is_some() {
                return FillerControlFlow::Finished;
            }
            if tx.max_fee_per_gas().is_some() &&
                tx.max_priority_fee_per_gas().is_some() &&
                tx.gas_limit().is_some()
            {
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
        if self.wallet.is_some() {
            // Seismic transactions cannot be CREATE transactions
            let seismic_tx: &SeismicTransactionRequest = tx.as_ref();
            if seismic_tx.is_seismic() && tx.to().is_none() {
                return Err(TransportErrorKind::custom_str(
                    "Seismic transactions cannot be CREATE transactions (no `to` address). Deploy contracts with regular transactions."
                ).into());
            }

            // Fetch gas_price if not set
            let gas_price = match tx.gas_price() {
                Some(price) => price,
                None => provider.get_gas_price().await?,
            };

            if let Some(limit) = tx.gas_limit() {
                Ok((Some(GasFillable::Legacy { gas_limit: limit, gas_price }), None))
            } else {
                // Defer estimation to fill() where we sign the tx before sending.
                let rpc_url = self.rpc_url.as_ref().ok_or_else(|| {
                    TransportErrorKind::custom_str("RPC URL required for seismic gas estimation")
                })?;
                let client = RpcClient::new_http(rpc_url.clone());
                let latest_block =
                    provider.get_block_by_number(BlockNumberOrTag::Latest).await?.ok_or_else(
                        || TransportErrorKind::custom_str("Failed to fetch latest block"),
                    )?;
                let block_gas_limit = latest_block.header().gas_limit();
                // `prepare` runs before the elements filler encrypts, so this is plaintext.
                let plaintext = N::get_request_input(tx).cloned();
                Ok((None, Some((gas_price, block_gas_limit, client, plaintext))))
            }
        } else {
            // No wallet — fall back to standard unsigned GasFiller
            Ok((Some(GasFiller::prepare(&self.inner, provider, tx).await?), None))
        }
    }

    async fn fill(
        &self,
        fillable: Self::Fillable,
        tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        let (immediate_fill, deferred_estimate) = fillable;

        if let Some(gas_fillable) = immediate_fill {
            GasFiller::fill(&self.inner, gas_fillable, tx).await
        } else if let Some((gas_price, block_gas_limit, client, plaintext)) = deferred_estimate {
            let wallet = self.wallet.as_ref().ok_or_else(|| {
                TransportErrorKind::custom_str("Wallet required for seismic gas estimation")
            })?;

            let mut tx_for_estimate = match &tx {
                SendableTx::Builder(builder) => builder.clone(),
                SendableTx::Envelope(_) => {
                    return Err(TransportErrorKind::custom_str(
                        "Cannot estimate gas on already-signed transaction",
                    )
                    .into());
                }
            };

            // Set temporary gas fields so the tx is complete enough to sign
            tx_for_estimate.set_gas_limit(block_gas_limit);
            tx_for_estimate.set_gas_price(gas_price);

            // Nodes require a signed simulation to declare `signed_read = true`, and that flag
            // is bound into the AEAD's AAD, so the twin needs its own elements and its own
            // ciphertext. A fresh encryption nonce keeps it off the write's (key, nonce) pair.
            let seismic_estimate: &SeismicTransactionRequest = tx_for_estimate.as_ref();
            if seismic_estimate.is_seismic() {
                let (encapsulated_key, shared_secret) = self
                    .encryption
                    .as_ref()
                    .ok_or_else(|| {
                        TransportErrorKind::custom_str(
                            "Encryption keys required to build the signed-read gas estimate",
                        )
                    })?
                    .keys()?;
                let plaintext = plaintext.ok_or_else(|| {
                    TransportErrorKind::custom_str("Missing calldata for seismic gas estimation")
                })?;

                let elements = seismic_estimate
                    .seismic_elements
                    .clone()
                    .unwrap_or_default()
                    .with_encapsulated_key(encapsulated_key.clone())
                    .with_signed_read(true)
                    .with_encryption_nonce(TxSeismicElements::get_rand_encryption_nonce());

                let estimate_builder: &mut SeismicTransactionRequest = tx_for_estimate.as_mut();
                estimate_builder.set_seismic_elements(elements);

                let sender = tx_for_estimate.from().ok_or_else(|| {
                    TransportErrorKind::custom_str("Sender required for seismic gas estimation")
                })?;
                let metadata = tx_for_estimate.metadata(sender).map_err(|e| {
                    TransportErrorKind::custom_str(&format!("Error creating metadata: {:?}", e))
                })?;
                let encrypted =
                    metadata.client_encrypt(&plaintext, shared_secret).map_err(|e| {
                        TransportErrorKind::custom_str(&format!("Error encrypting input: {:?}", e))
                    })?;
                N::set_request_input(&mut tx_for_estimate, encrypted).map_err(|_| {
                    TransportErrorKind::custom_str("Error setting encrypted estimate input")
                })?;
            }

            // Sign and send as bytes so the node can authenticate the sender
            let envelope = tx_for_estimate
                .build(wallet)
                .await
                .map_err(|e| TransportErrorKind::custom_str(&format!("{e:?}")))?;
            let encoded_tx = Bytes::from(envelope.encoded_2718());
            let gas: U256 = client.request("eth_estimateGas", (encoded_tx,)).await?;
            let gas_limit: u64 = gas
                .try_into()
                .map_err(|_| TransportErrorKind::custom_str("Gas estimate exceeds u64::MAX"))?;

            let gas_fillable = GasFillable::Legacy { gas_limit, gas_price };
            GasFiller::fill(&self.inner, gas_fillable, tx).await
        } else {
            Err(TransportErrorKind::custom_str(
                "Invalid fillable state: neither immediate nor deferred gas estimation available",
            )
            .into())
        }
    }
}

/// Default number of blocks to add to current block for transaction expiration
pub const BLOCKS_WINDOW: u64 = 100;

/// Generates seismic elements and encrypts transaction input.
/// Generates one provider keypair for the client that is reused for all transactions.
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

    // A caller can copy the public encapsulated key from an earlier transaction. Only a
    // valid AEAD tag binds this input to this request and to the provider's secret.
    fn is_encrypted(&self, tx: &SeismicTransactionRequest) -> TransportResult<bool> {
        let (Some(elements), Ok((key, secret))) = (&tx.seismic_elements, &self.encryption.0) else {
            return Ok(false);
        };
        if elements.encapsulated_key != *key {
            return Ok(false);
        }
        let invalid = || {
            TransportErrorKind::custom_str(
                "input does not authenticate under the supplied encapsulated key",
            )
        };
        let metadata = tx.metadata(tx.inner.from.ok_or_else(invalid)?).map_err(|_| invalid())?;
        let ciphertext = tx.inner.input.input().ok_or_else(invalid)?;
        let _plaintext = Zeroizing::new(
            secret
                .decrypt_aead(
                    AesKeyDomain::TxRequest,
                    ciphertext,
                    elements.get_enclave_nonce(),
                    &metadata.encode_as_aad(),
                )
                .map_err(|_| invalid())?,
        );
        Ok(true)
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

            let has_input = N::get_request_input(tx).map_or(false, |i| !i.is_empty());

            if has_input {
                if matches!(self.is_encrypted(seismic_tx), Ok(true)) {
                    FillerControlFlow::Finished
                } else {
                    FillerControlFlow::Ready
                }
            } else {
                // Empty input, nothing to encrypt
                FillerControlFlow::Finished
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
        if seismic_tx.is_seismic() && self.is_encrypted(seismic_tx)? {
            return Ok(None);
        }

        // If this is not a seismic tx or has no input, skip
        if !seismic_tx.is_seismic() {
            return Ok(None);
        }

        // Seismic transactions cannot be CREATE transactions
        if tx.to().is_none() {
            return Err(TransportErrorKind::custom_str(
                "Cannot encrypt calldata for CREATE transactions. Seismic transactions must have a `to` address."
            ).into());
        }

        // Get plaintext input - if empty, no encryption needed
        let Some(plaintext) = N::get_request_input(tx) else {
            return Ok(None);
        };
        if plaintext.is_empty() {
            return Ok(None);
        }
        let plaintext = plaintext.clone();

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
