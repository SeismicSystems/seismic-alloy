use super::{CalldataEncryption, BLOCKS_WINDOW};
use crate::{seismic_network::SeismicNetwork, wallet::SeismicWallet};
use alloy_network::{eip2718::Encodable2718, Network, NetworkWallet, TransactionBuilder};
use alloy_primitives::{Bytes, B256, U256};
use alloy_provider::{fillers::GasFillable, SendableTx};
use alloy_rpc_client::RpcClientInner;
use alloy_transport::{TransportErrorKind, TransportResult};
use seismic_alloy_consensus::{
    InputDecryptionElements, TxSeismicElements, WireGas, ML_DSA_65_SIGNATURE_GAS,
    SEISMIC_TX_TYPE_ID,
};
use seismic_alloy_rpc_types::SeismicTransactionRequest;
use std::sync::Arc;

/// Inputs for a signed gas simulation, including the plaintext used to encrypt its twin.
#[doc(hidden)]
pub struct SignedEstimate {
    pub(super) block_hash: B256,
    pub(super) block_number: u64,
    pub(super) base_fee: u64,
    pub(super) client: Arc<RpcClientInner>,
    pub(super) plaintext: Bytes,
}

impl core::fmt::Debug for SignedEstimate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedEstimate")
            .field("block_number", &self.block_number)
            .finish_non_exhaustive()
    }
}

/// Whether a plain (non-seismic) request needs an empty access list so that
/// [`alloy_rpc_types_eth::TransactionRequest`] builds it as EIP-2930 (`0x01`) rather than
/// Legacy (`0x00`).
///
/// Upstream `TransactionRequest::preferred_type` ignores `transaction_type` and only selects
/// EIP-2930 when `access_list` is present. This applies both when a caller explicitly sets
/// `transaction_type = Some(1)` without an `access_list` and when a post-quantum (ML-DSA-65)
/// signer sends an untyped legacy-priced request (since PQ signers cannot sign Legacy txs).
pub(super) fn needs_access_list<N: SeismicNetwork>(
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
    let request: &SeismicTransactionRequest = tx.as_ref();
    if request.is_seismic() || request.inner.access_list.is_some() {
        return false;
    }
    if request.inner.transaction_type == Some(1) {
        return true;
    }
    let sender = tx.from().unwrap_or_else(|| wallet.default_signer_address());
    wallet.is_pq_signer(sender) &&
        request.inner.transaction_type.is_none() &&
        request.inner.max_fee_per_gas.is_none() &&
        request.inner.max_priority_fee_per_gas.is_none() &&
        request.inner.authorization_list.is_none() &&
        request.inner.blob_versioned_hashes.is_none()
}

/// Estimates the gas limit for `tx` via an authenticated `eth_estimateGas` call (using a
/// signed-read twin when ML-KEM calldata encryption is available, or the signed transparent
/// transaction itself against pre-ML-KEM nodes) and updates `fees` in place.
pub(super) async fn estimate_with_signed_twin<N: SeismicNetwork>(
    pending: SignedEstimate,
    fees: &mut GasFillable,
    wallet: Option<&SeismicWallet<N>>,
    encryption: Option<&CalldataEncryption>,
    tx: &SendableTx<N>,
) -> TransportResult<()>
where
    <N as Network>::TransactionRequest: AsRef<SeismicTransactionRequest>
        + AsMut<SeismicTransactionRequest>
        + InputDecryptionElements,
    <N as Network>::UnsignedTx: Send + Sync,
{
    let SignedEstimate { block_hash, block_number, base_fee, client, plaintext } = pending;
    let (block_gas_limit, gas_price) = match &*fees {
        GasFillable::Legacy { gas_limit, gas_price } => (*gas_limit, *gas_price),
        GasFillable::Eip1559 { gas_limit, estimate } => (
            *gas_limit,
            estimate
                .max_fee_per_gas
                .min(u128::from(base_fee).saturating_add(estimate.max_priority_fee_per_gas)),
        ),
    };
    let wallet = wallet.ok_or_else(|| {
        TransportErrorKind::custom_str("Wallet required for seismic gas estimation")
    })?;

    let mut tx_for_estimate = match tx {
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

    let request: &SeismicTransactionRequest = tx_for_estimate.as_ref();
    if !encryption.is_some_and(CalldataEncryption::is_available) && !request.is_seismic() {
        // Without usable ML-KEM-768 calldata encryption (none configured, or a node that
        // predates it) there is no twin. A transparent write has nothing to encrypt: it is
        // signed as it will be sent, so the node authenticates the sender and estimates the
        // very transaction.
        match &*fees {
            GasFillable::Legacy { gas_price, .. } => tx_for_estimate.set_gas_price(*gas_price),
            GasFillable::Eip1559 { estimate, .. } => {
                tx_for_estimate.set_max_fee_per_gas(estimate.max_fee_per_gas);
                tx_for_estimate.set_max_priority_fee_per_gas(estimate.max_priority_fee_per_gas);
            }
        }
        let limit = estimate_signed(&client, wallet, tx_for_estimate).await?;
        match fees {
            GasFillable::Legacy { gas_limit, .. } | GasFillable::Eip1559 { gas_limit, .. } => {
                *gas_limit = limit;
            }
        }
        return Ok(());
    }
    let encryption = encryption.ok_or_else(|| {
        TransportErrorKind::custom_str("Encryption keys required for signed gas estimation")
    })?;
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
        estimate.inner.transaction_type = Some(SEISMIC_TX_TYPE_ID);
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
        let encrypted = metadata.client_encrypt(&plaintext, shared_secret).map_err(|e| {
            TransportErrorKind::custom_str(&format!("Error encrypting input: {:?}", e))
        })?;
        N::set_request_input(&mut tx_for_estimate, encrypted.clone()).map_err(|_| {
            TransportErrorKind::custom_str("Error setting encrypted estimate input")
        })?;
        (sender, encrypted)
    };

    let gas_limit = estimate_signed(&client, wallet, tx_for_estimate).await?;

    let signature_gas = if wallet.is_pq_signer(sender) { ML_DSA_65_SIGNATURE_GAS } else { 0 };

    if let Some(builder) = tx.as_builder() {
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
        match fees {
            GasFillable::Legacy { gas_limit, .. } | GasFillable::Eip1559 { gas_limit, .. } => {
                *gas_limit = limit;
            }
        }
    }
    Ok(())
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
