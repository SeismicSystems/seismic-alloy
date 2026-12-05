//! Custom fillers for the Seismic provider
//!
//! Normally fillers go in alloy-provider, but we need to put them here because
//! we need it to impl RecommendedFillers for the [`Seismic`] network.

use crate::{seismic_network::SeismicNetwork, wallet::SeismicWallet};
use alloy_consensus::BlockHeader;
use alloy_network::{
    eip2718::Encodable2718, BlockResponse, Network, NetworkWallet, TransactionBuilder,
};
use alloy_network_primitives::HeaderResponse;
use alloy_primitives::{Bytes, B256, U256};
use alloy_provider::{
    fillers::{FillerControlFlow, GasFillable, TxFiller},
    utils::Eip1559Estimation,
    Provider, SendableTx,
};
use alloy_rpc_client::{RpcClient, RpcClientInner};
use alloy_rpc_types_eth::BlockNumberOrTag;
use alloy_transport::{TransportErrorKind, TransportResult};
use seismic_alloy_consensus::{
    InputDecryptionElements, TxSeismicElements, WireGas, ML_DSA_65_SIGNATURE_GAS,
};
use seismic_alloy_rpc_types::SeismicTransactionRequest;
use seismic_crypto::{
    pq::{Kem, SharedSecret, TxKem},
    AesKeyDomain,
};
use std::sync::Arc;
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

/// Whether a plain (non-seismic) request needs an empty access list to promote it from
/// Legacy (`0x00`) to EIP-2930 (`0x01`).
///
/// Post-quantum (ML-DSA-65) signers cannot sign Legacy transactions, so a plain request
/// with no EIP-1559 fee fields or explicit type is promoted to EIP-2930. Classical ECDSA
/// signers support Legacy transactions natively and are left untouched.
fn needs_access_list<N: SeismicNetwork>(
    wallet: Option<&SeismicWallet<N>>,
    tx: &N::TransactionRequest,
) -> bool
where
    N::TransactionRequest: AsRef<SeismicTransactionRequest>,
    N::UnsignedTx: Send + Sync,
{
    let Some(wallet) = wallet else {
        return false;
    };
    let sender = tx.from().unwrap_or_else(|| wallet.default_signer_address());
    if !wallet.is_pq_signer(sender) {
        return false;
    }
    let request: &SeismicTransactionRequest = tx.as_ref();
    !request.is_seismic() &&
        request.inner.transaction_type.is_none() &&
        request.inner.max_fee_per_gas.is_none() &&
        request.inner.max_priority_fee_per_gas.is_none() &&
        request.inner.access_list.is_none() &&
        request.inner.authorization_list.is_none() &&
        request.inner.blob_versioned_hashes.is_none()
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

/// Inputs for a signed gas simulation, including the plaintext used to encrypt its twin.
#[doc(hidden)]
pub struct SignedEstimate {
    block_hash: B256,
    block_number: u64,
    base_fee: u64,
    client: Arc<RpcClientInner>,
    plaintext: Bytes,
}

impl core::fmt::Debug for SignedEstimate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedEstimate")
            .field("block_number", &self.block_number)
            .finish_non_exhaustive()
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
            // With wallet: gas estimation is deferred to fill() where we can sign.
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
        let fees = if !request.is_seismic() &&
            (matches!(
                request.preferred_type(),
                seismic_alloy_consensus::SeismicTxType::Eip4844 |
                    seismic_alloy_consensus::SeismicTxType::Eip7702
            ) || matches!(request.inner.transaction_type, Some(2..=4)) ||
                tx.max_fee_per_gas().is_some() ||
                tx.max_priority_fee_per_gas().is_some())
        {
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
        }

        if let Some(SignedEstimate { block_hash, block_number, base_fee, client, plaintext }) =
            pending
        {
            let (block_gas_limit, gas_price) = match &fees {
                GasFillable::Legacy { gas_limit, gas_price } => (*gas_limit, *gas_price),
                GasFillable::Eip1559 { gas_limit, estimate } => (
                    *gas_limit,
                    estimate.max_fee_per_gas.min(
                        u128::from(base_fee).saturating_add(estimate.max_priority_fee_per_gas),
                    ),
                ),
            };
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

            let encryption = self.encryption.as_ref().ok_or_else(|| {
                TransportErrorKind::custom_str("Encryption keys required for signed gas estimation")
            })?;
            let request: &SeismicTransactionRequest = tx_for_estimate.as_ref();
            if !encryption.is_available() && !request.is_seismic() {
                // A node that predates ML-KEM-768 calldata encryption cannot open a twin. A
                // transparent write has nothing to encrypt: it is signed as it will be sent, so
                // the node authenticates the sender and estimates the very transaction.
                match &fees {
                    GasFillable::Legacy { gas_price, .. } => {
                        tx_for_estimate.set_gas_price(*gas_price)
                    }
                    GasFillable::Eip1559 { estimate, .. } => {
                        tx_for_estimate.set_max_fee_per_gas(estimate.max_fee_per_gas);
                        tx_for_estimate
                            .set_max_priority_fee_per_gas(estimate.max_priority_fee_per_gas);
                    }
                }
                let limit = estimate_signed(&client, wallet, tx_for_estimate).await?;
                match &mut fees {
                    GasFillable::Legacy { gas_limit, .. } |
                    GasFillable::Eip1559 { gas_limit, .. } => *gas_limit = limit,
                }
                return GasFiller::fill(&self.inner, fees, tx).await;
            }
            tx_for_estimate.set_gas_price(gas_price);

            // Nodes require a signed simulation to declare `signed_read = true`, and that flag
            // is bound into the AEAD's AAD, so the twin needs its own elements and its own
            // ciphertext. A fresh encryption nonce keeps it off the write's (key, nonce) pair.
            let (encapsulated_key, shared_secret) = encryption.keys()?;
            let (sender, twin_input) = {
                let estimate: &mut SeismicTransactionRequest = tx_for_estimate.as_mut();
                let elements = estimate.seismic_elements.clone().unwrap_or_else(|| {
                    TxSeismicElements::default()
                        .with_recent_block_hash(block_hash)
                        .with_expires_at_block(block_number.saturating_add(BLOCKS_WINDOW))
                });
                estimate.inner.transaction_type = Some(seismic_alloy_consensus::SEISMIC_TX_TYPE_ID);
                estimate.inner.max_fee_per_gas = None;
                estimate.inner.max_priority_fee_per_gas = None;
                estimate.inner.access_list = None;
                estimate.set_seismic_elements(
                    elements
                        .with_encapsulated_key(encapsulated_key.clone())
                        .with_signed_read(true)
                        .with_encryption_nonce(TxSeismicElements::get_rand_encryption_nonce()),
                );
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
                N::set_request_input(&mut tx_for_estimate, encrypted.clone()).map_err(|_| {
                    TransportErrorKind::custom_str("Error setting encrypted estimate input")
                })?;
                (sender, encrypted)
            };

            let gas_limit = estimate_signed(&client, wallet, tx_for_estimate).await?;

            let signature_gas =
                if wallet.is_pq_signer(sender) { ML_DSA_65_SIGNATURE_GAS } else { 0 };

            if let Some(builder) = tx.as_mut_builder() {
                let request: &SeismicTransactionRequest = builder.as_ref();
                let is_create = builder.to().is_none();
                let input = N::get_request_input(builder).map_or(&[][..], |b| b.as_ref());
                // The node meters the twin's signed input the way a block would, so the estimate
                // already pays for the twin's bytes. What is sent carries different bytes: a
                // shielded write its own ciphertext, a transparent write its calldata.
                let awaits_encryption = request.is_seismic() &&
                    request
                        .seismic_elements
                        .as_ref()
                        .is_none_or(|elements| elements.encapsulated_key != *encapsulated_key);
                let actual = if awaits_encryption {
                    // Its ciphertext will be as long as the twin's; assume the costliest bytes.
                    WireGas::upper_bound(twin_input.len(), is_create, signature_gas)
                } else {
                    WireGas::new(input, is_create, signature_gas)
                };
                let twin = WireGas::new(&twin_input, is_create, signature_gas);
                let limit = gas_limit_from_twin_estimate(gas_limit, twin, actual);
                match &mut fees {
                    GasFillable::Legacy { gas_limit, .. } |
                    GasFillable::Eip1559 { gas_limit, .. } => *gas_limit = limit,
                }
            }
        }
        GasFiller::fill(&self.inner, fees, tx).await
    }
}

/// Signs `tx` and sends it to `eth_estimateGas` as bytes, so the node can authenticate the sender.
async fn estimate_signed<N: SeismicNetwork>(
    client: &RpcClientInner,
    wallet: &SeismicWallet<N>,
    tx: N::TransactionRequest,
) -> TransportResult<u64>
where
    N::UnsignedTx: Send + Sync,
{
    let envelope =
        tx.build(wallet).await.map_err(|e| TransportErrorKind::custom_str(&format!("{e:?}")))?;
    let encoded_tx = Bytes::from(envelope.encoded_2718());
    let gas: U256 = client.request("eth_estimateGas", (encoded_tx,)).await?;
    gas.try_into()
        .map_err(|_| TransportErrorKind::custom_str("Gas estimate exceeds u64::MAX").into())
}

/// Gas limit for a transaction from the node's `eth_estimateGas` of its signed-read twin.
///
/// The node meters the twin's signed input exactly as block execution would, so `estimate`
/// already covers the twin's intrinsic gas and floor. The transaction that is sent has different
/// input bytes (for a shielded write, a ciphertext of the same length under another nonce and
/// AAD), so the limit is
/// `max(estimate + max(0, actual.intrinsic - twin.intrinsic), actual.pool_minimum())`:
/// the estimate is raised by whatever the actual bytes cost beyond the twin's, never lowered,
/// and is never below what the pool and the EVM require of the actual transaction.
///
/// `twin` and `actual` must be metered with the same `signature_gas`, that of the scheme that
/// signs both. Intrinsic gas that [`WireGas`] leaves out (an authorization list) is the same for
/// both, so it is in `estimate` and cancels in the difference.
pub fn gas_limit_from_twin_estimate(estimate: u64, twin: WireGas, actual: WireGas) -> u64 {
    estimate
        .saturating_add(actual.intrinsic.saturating_sub(twin.intrinsic))
        .max(actual.pool_minimum())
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
mod tests {
    use super::*;
    use crate::{
        foundry::SeismicFoundry,
        wallet::{EcdsaSigner, PqSigner},
        SeismicReth,
    };
    use alloy_primitives::Address;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_transport::mock::Asserter;
    use seismic_crypto::pq::TxIoKeypair;

    /// The TEE key of a node that predates ML-KEM-768 calldata encryption: a compressed
    /// secp256k1 point.
    const SECP256K1_TEE_PUBKEY: [u8; 33] = [0x02; 33];

    /// The gas the mocked node answers `eth_estimateGas` with.
    const NODE_ESTIMATE: u64 = 54_321;

    /// Has an ECDSA wallet's gas filler choose the gas limit of `request`. Returns the outcome
    /// and whether the node was asked for an estimate.
    fn estimated(
        encryption: CalldataEncryption,
        mut request: SeismicTransactionRequest,
        fees: GasFillable,
    ) -> (TransportResult<SeismicTransactionRequest>, bool) {
        let pk: PrivateKeySigner =
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
        request.inner.from = Some(pk.address());
        request.inner.nonce = Some(0);
        request.inner.chain_id = Some(31337);
        let filler = SeismicGasFiller::<SeismicReth>::new(
            "http://localhost:8545".parse().unwrap(),
            SeismicWallet::new(EcdsaSigner::new(pk)),
        )
        .with_encryption(encryption);

        let node = Asserter::new();
        node.push_success(&U256::from(NODE_ESTIMATE));
        let pending = SignedEstimate {
            block_hash: B256::repeat_byte(0x11),
            block_number: 1,
            base_fee: 1,
            client: RpcClient::mocked(node.clone()).into_inner(),
            plaintext: request.inner.input.input().cloned().unwrap_or_default(),
        };
        let filled = futures::executor::block_on(
            filler.fill((fees, Some(pending)), SendableTx::Builder(request)),
        )
        .map(|filled| match filled {
            SendableTx::Builder(request) => request,
            SendableTx::Envelope(_) => panic!("expected a builder"),
        });
        let asked = node.read_q().is_empty();
        (filled, asked)
    }

    fn tx_type(request: &SeismicTransactionRequest) -> u8 {
        TransactionBuilder::<SeismicReth>::output_tx_type(request).into()
    }

    #[tokio::test]
    async fn estimates_use_the_plaintext_of_an_already_sealed_request() {
        let signer = PrivateKeySigner::random();
        let sender = signer.address();
        let encryption = CalldataEncryption::for_tee_pubkey(TxIoKeypair::well_known().public_key());
        let (key, secret) = encryption.keys().unwrap();
        let mut request =
            SeismicTransactionRequest::default().to(sender).from(sender).nonce(0).seismic();
        request.inner.chain_id = Some(31337);
        request.inner.gas_price = Some(1);
        request
            .set_seismic_elements(TxSeismicElements::default().with_encapsulated_key(key.clone()));
        let expected = Bytes::from_static(b"contract input");
        request.inner.input =
            request.metadata(sender).unwrap().client_encrypt(&expected, secret).unwrap().into();
        let filler =
            SeismicGasFiller::<SeismicReth>::from_wallet(SeismicWallet::from_ecdsa_signer(signer))
                .with_encryption(encryption);
        let node = Asserter::new();
        node.push_success(&<SeismicReth as Network>::BlockResponse::default());
        let provider = alloy_provider::RootProvider::new(RpcClient::mocked(node));
        let (_, pending) = filler.prepare(&provider, &request).await.unwrap();
        assert_eq!(pending.unwrap().plaintext, expected);
    }

    #[tokio::test]
    async fn blob_and_delegation_requests_fill_dynamic_fees_without_fee_hints() {
        for ty in [3, 4] {
            let filler = SeismicGasFiller::<SeismicReth>::from_wallet(
                SeismicWallet::from_ecdsa_signer(PrivateKeySigner::random()),
            );
            let request = SeismicTransactionRequest::default()
                .to(Address::ZERO)
                .transaction_type(ty)
                .gas_limit(500_000);
            let node = Asserter::new();
            node.push_success(&alloy_rpc_types_eth::FeeHistory {
                base_fee_per_gas: vec![1, 1],
                ..Default::default()
            });
            let provider = alloy_provider::RootProvider::new(RpcClient::mocked(node));
            let (fees, _) = filler.prepare(&provider, &request).await.unwrap();
            assert!(matches!(fees, GasFillable::Eip1559 { .. }));
        }
    }

    /// A node that predates ML-KEM-768 calldata encryption cannot open an estimate twin. A
    /// transparent write is then estimated as the transaction it is, of the type it asks for.
    #[test]
    fn transparent_write_is_estimated_as_itself_without_calldata_encryption() {
        let unavailable = || CalldataEncryption::for_tee_pubkey(&SECP256K1_TEE_PUBKEY);
        let transfer = || SeismicTransactionRequest::default().to(Address::ZERO);

        let fees = GasFillable::Legacy { gas_limit: 30_000_000, gas_price: 1 };
        let (filled, asked) = estimated(unavailable(), transfer(), fees);
        let filled = filled.unwrap();
        assert!(asked);
        assert_eq!(filled.inner.gas, Some(NODE_ESTIMATE));
        assert!(filled.seismic_elements.is_none());
        assert_eq!(tx_type(&filled), 0);

        let mut eip1559 = transfer();
        eip1559.inner.transaction_type = Some(2);
        let fees = GasFillable::Eip1559 {
            gas_limit: 30_000_000,
            estimate: Eip1559Estimation { max_fee_per_gas: 2, max_priority_fee_per_gas: 1 },
        };
        let (filled, asked) = estimated(unavailable(), eip1559, fees);
        let filled = filled.unwrap();
        assert!(asked);
        assert_eq!(filled.inner.gas, Some(NODE_ESTIMATE));
        assert!(filled.seismic_elements.is_none());
        assert_eq!(tx_type(&filled), 2);
    }

    /// A shielded write has no estimate without calldata encryption, and nothing is sent.
    #[test]
    fn shielded_write_is_not_estimated_without_calldata_encryption() {
        let fees = GasFillable::Legacy { gas_limit: 30_000_000, gas_price: 1 };
        let (filled, asked) = estimated(
            CalldataEncryption::for_tee_pubkey(&SECP256K1_TEE_PUBKEY),
            SeismicTransactionRequest::default().to(Address::ZERO).seismic(),
            fees,
        );

        assert!(!asked);
        let err = filled.unwrap_err().to_string();
        let expected = format!(
            "node is not ML-KEM-768 enabled (got {}-byte TEE key, expected {})",
            SECP256K1_TEE_PUBKEY.len(),
            TxKem::ENCAPSULATION_KEY_LEN
        );
        assert!(err.contains(&expected), "unexpected error: {err}");
    }

    /// With calldata encryption, a transparent write is still estimated through its twin.
    #[test]
    fn transparent_write_is_estimated_through_a_twin_with_calldata_encryption() {
        let fees = GasFillable::Legacy { gas_limit: 30_000_000, gas_price: 1 };
        let (filled, asked) = estimated(
            CalldataEncryption::for_tee_pubkey(TxIoKeypair::well_known().public_key()),
            SeismicTransactionRequest::default().to(Address::ZERO),
            fees,
        );

        let filled = filled.unwrap();
        assert!(asked);
        assert_eq!(filled.inner.gas, Some(NODE_ESTIMATE));
        assert!(filled.seismic_elements.is_none());
        assert_eq!(tx_type(&filled), 0);
    }

    /// Runs a plain request through the gas filler and returns the type it builds as.
    fn filled_tx_type<N: SeismicNetwork>(
        wallet: SeismicWallet<N>,
        request: SeismicTransactionRequest,
        fees: GasFillable,
    ) -> u8
    where
        N::TransactionRequest: AsRef<SeismicTransactionRequest>
            + AsMut<SeismicTransactionRequest>
            + From<SeismicTransactionRequest>
            + InputDecryptionElements,
        N::UnsignedTx: Send + Sync,
    {
        let filler = SeismicGasFiller::<N>::new("http://localhost:8545".parse().unwrap(), wallet);
        let request: N::TransactionRequest = request.into();
        let filled =
            futures::executor::block_on(filler.fill((fees, None), SendableTx::Builder(request)))
                .unwrap();
        let SendableTx::Builder(request) = filled else { panic!("expected a builder") };
        assert!(filler.status(&request).is_finished());
        request.output_tx_type().into()
    }

    #[test]
    fn pq_plain_requests_promote_legacy_to_eip2930() {
        let request = || {
            let mut request = SeismicTransactionRequest::default().to(Address::ZERO);
            request.inner.nonce = Some(0);
            request.inner.chain_id = Some(31337);
            request
        };
        let legacy_fees = || GasFillable::Legacy { gas_limit: 100_000, gas_price: 1 };

        // Priced by the filler with a PQ wallet -> promoted to EIP-2930 (type 1).
        assert_eq!(
            filled_tx_type::<SeismicReth>(
                SeismicWallet::new(PqSigner::from_seed(&[1; 32])),
                request(),
                legacy_fees(),
            ),
            1
        );
        assert_eq!(
            filled_tx_type::<SeismicFoundry>(
                SeismicWallet::new(PqSigner::from_seed(&[1; 32])),
                request(),
                legacy_fees(),
            ),
            1
        );

        // Fully priced by the caller as a legacy transaction with a PQ wallet -> promoted to 2930.
        let mut priced = request();
        priced.inner.gas_price = Some(1);
        priced.inner.gas = Some(100_000);
        assert_eq!(
            filled_tx_type::<SeismicReth>(
                SeismicWallet::new(PqSigner::from_seed(&[1; 32])),
                priced,
                legacy_fees(),
            ),
            1
        );
    }

    #[test]
    fn ecdsa_plain_requests_remain_legacy() {
        let pk: PrivateKeySigner =
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
        let mut request = SeismicTransactionRequest::default().to(Address::ZERO);
        request.inner.nonce = Some(0);
        request.inner.chain_id = Some(31337);
        let legacy_fees = GasFillable::Legacy { gas_limit: 100_000, gas_price: 1 };

        assert_eq!(
            filled_tx_type::<SeismicReth>(
                SeismicWallet::new(EcdsaSigner::new(pk.clone())),
                request.clone(),
                legacy_fees.clone(),
            ),
            0
        );
        assert_eq!(
            filled_tx_type::<SeismicFoundry>(
                SeismicWallet::new(EcdsaSigner::new(pk)),
                request,
                legacy_fees,
            ),
            0
        );
    }

    /// Twin and actual ciphertexts have the same length but not the same bytes. Whatever the
    /// zero / non-zero split of either, a limit derived from the twin's estimate must cover the
    /// actual transaction.
    #[test]
    fn twin_estimate_limit_covers_actual_wire_gas_for_any_byte_composition() {
        const LEN: usize = 1_000;
        let compositions: [Vec<u8>; 3] = [
            vec![0x00; LEN],
            vec![0xff; LEN],
            (0..LEN).map(|i| if i % 2 == 0 { 0x00 } else { 0xff }).collect(),
        ];
        for signature_gas in [0, ML_DSA_65_SIGNATURE_GAS] {
            for is_create in [false, true] {
                for twin_input in &compositions {
                    for actual_input in &compositions {
                        let twin = WireGas::new(twin_input, is_create, signature_gas);
                        let actual = WireGas::new(actual_input, is_create, signature_gas);

                        // An estimate that is exactly what the twin's own bytes require.
                        let limit = gas_limit_from_twin_estimate(twin.pool_minimum(), twin, actual);
                        assert!(limit >= actual.pool_minimum());
                        assert!(limit >= twin.pool_minimum(), "the estimate is never lowered");

                        // An estimate that also pays for execution: the actual transaction
                        // must be left the same execution gas on top of its own intrinsic gas.
                        for execution in [1, 30_000, 5_000_000] {
                            let limit = gas_limit_from_twin_estimate(
                                twin.intrinsic + execution,
                                twin,
                                actual,
                            );
                            assert!(limit >= actual.intrinsic + execution);
                            assert!(limit >= actual.pool_minimum());
                        }

                        // The fallback for an actual ciphertext that is not known yet.
                        let bound = WireGas::upper_bound(LEN, is_create, signature_gas);
                        assert!(
                            gas_limit_from_twin_estimate(twin.pool_minimum(), twin, bound) >= limit
                        );
                    }
                }
            }
        }

        // The two extremes, spelled out: a twin of zero bytes against an actual with none...
        let zeros = WireGas::new(&[0x00; LEN], false, 0);
        let non_zeros = WireGas::new(&[0xff; LEN], false, 0);
        assert_eq!(
            gas_limit_from_twin_estimate(zeros.pool_minimum(), zeros, non_zeros),
            non_zeros.pool_minimum()
        );
        // ...and the reverse, where the estimate already exceeds what the actual bytes need.
        assert_eq!(
            gas_limit_from_twin_estimate(non_zeros.pool_minimum(), non_zeros, zeros),
            non_zeros.pool_minimum()
        );
    }

    /// The node's estimate already meters the signed input, so nothing is added on top of it
    /// when the actual bytes cost what the twin's did.
    #[test]
    fn twin_estimate_limit_does_not_double_count_wire_gas() {
        let twin_input: Vec<u8> = (0..1_000u32).map(|i| (i % 7) as u8).collect();
        let mut actual_input = twin_input.clone();
        actual_input.reverse();
        for signature_gas in [0, ML_DSA_65_SIGNATURE_GAS] {
            let twin = WireGas::new(&twin_input, false, signature_gas);
            let actual = WireGas::new(&actual_input, false, signature_gas);
            assert_eq!(twin, actual);

            let estimate = twin.pool_minimum() + 250_000;
            assert_eq!(gas_limit_from_twin_estimate(estimate, twin, actual), estimate);
        }

        // Only the difference in intrinsic gas is added when the bytes do differ: 10 bytes
        // turning from zero to non-zero cost 10 * (16 - 4).
        let twin = WireGas::new(&[0x00; 100], false, 0);
        let mut actual_input = [0x00; 100];
        actual_input[..10].fill(0xff);
        let actual = WireGas::new(&actual_input, false, 0);
        assert_eq!(gas_limit_from_twin_estimate(1_000_000, twin, actual), 1_000_000 + 120);
    }

    /// When the estimate is below what the pool requires, the limit is the pool minimum of the
    /// scheme that signs: ML-DSA-65 costs exactly its signature gas more than ECDSA.
    #[test]
    fn twin_estimate_limit_pool_minimum_includes_the_signature_gas() {
        let input = [0xab; 200];
        let ecdsa = WireGas::new(&input, false, 0);
        let pq = WireGas::new(&input, false, ML_DSA_65_SIGNATURE_GAS);

        let ecdsa_limit = gas_limit_from_twin_estimate(0, ecdsa, ecdsa);
        let pq_limit = gas_limit_from_twin_estimate(0, pq, pq);
        assert_eq!(ecdsa_limit, ecdsa.pool_minimum());
        assert_eq!(pq_limit, pq.pool_minimum());
        assert_eq!(pq_limit - ecdsa_limit, ML_DSA_65_SIGNATURE_GAS);
    }
}
