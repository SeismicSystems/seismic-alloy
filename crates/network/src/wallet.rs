//! A wallet capable of signing transactions for the Seismic network with either
//! post-quantum (ML-DSA-65, recommended default) or classical ECDSA signers.

#[path = "signer.rs"]
mod signer;

pub use signer::{EcdsaSigner, PqSigner, SeismicTxSigner};

use crate::seismic_network::SeismicNetwork;
use alloy_consensus::SignableTransaction;
use alloy_network::NetworkWallet;
use alloy_primitives::{map::AddressHashMap, Address, Signature};
use alloy_signer::Signer;
use seismic_alloy_consensus::SeismicSignature;
use std::sync::Arc;

/// A wallet capable of signing transactions for the Seismic network with either
/// post-quantum ([`PqSigner`], recommended) or classical ECDSA ([`EcdsaSigner`]) signers.
#[derive(Clone)]
pub struct SeismicWallet<N: SeismicNetwork>
where
    N::UnsignedTx: Send + Sync,
{
    default: Address,
    signers: AddressHashMap<Arc<dyn SeismicTxSigner>>,
    _network: std::marker::PhantomData<N>,
}

impl<N: SeismicNetwork> Default for SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
{
    fn default() -> Self {
        Self {
            default: Address::ZERO,
            signers: AddressHashMap::default(),
            _network: std::marker::PhantomData,
        }
    }
}

impl<N: SeismicNetwork> std::fmt::Debug for SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeismicWallet")
            .field("default_signer", &self.default)
            .field("credentials", &self.signers.len())
            .finish()
    }
}

impl<N: SeismicNetwork, S> From<S> for SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
    S: SeismicTxSigner + 'static,
{
    fn from(signer: S) -> Self {
        Self::new(signer)
    }
}

impl<N: SeismicNetwork> SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
{
    /// Create a new wallet with the given signer as the default signer.
    pub fn new<S>(signer: S) -> Self
    where
        S: SeismicTxSigner + 'static,
    {
        let mut this = Self::default();
        this.register_default_signer(signer);
        this
    }

    /// Create a new wallet backed by a post-quantum [`PqSigner`] derived from `seed`.
    pub fn from_pq_seed(seed: &[u8; 32]) -> Result<Self, seismic_crypto::CryptoError> {
        PqSigner::from_seed(seed).map(Self::new)
    }

    /// Create a new wallet backed by a classical ECDSA signer (e.g.
    /// [`alloy_signer_local::PrivateKeySigner`]).
    pub fn from_ecdsa_signer<S>(signer: S) -> Self
    where
        S: Signer<Signature> + Send + Sync + 'static,
    {
        Self::new(EcdsaSigner::new(signer))
    }

    /// Register a new signer on this wallet. This signer will be used to sign
    /// [`TransactionRequest`] and [`TypedTransaction`] objects that specify the
    /// signer's address in the `from` field.
    ///
    /// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
    /// [`TypedTransaction`]: alloy_consensus::TypedTransaction
    pub fn register_signer<S>(&mut self, signer: S)
    where
        S: SeismicTxSigner + 'static,
    {
        self.signers.insert(signer.address(), Arc::new(signer));
    }

    /// Register a classical ECDSA signer on this wallet.
    pub fn register_ecdsa_signer<S>(&mut self, signer: S)
    where
        S: Signer<Signature> + Send + Sync + 'static,
    {
        self.register_signer(EcdsaSigner::new(signer));
    }

    /// Register a new signer on this wallet, and set it as the default signer.
    /// This signer will be used to sign [`TransactionRequest`] and
    /// [`TypedTransaction`] objects that do not specify a signer address in the
    /// `from` field.
    ///
    /// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
    /// [`TypedTransaction`]: alloy_consensus::TypedTransaction
    pub fn register_default_signer<S>(&mut self, signer: S)
    where
        S: SeismicTxSigner + 'static,
    {
        self.default = signer.address();
        self.register_signer(signer);
    }

    /// Sets the default signer to the given address.
    ///
    /// The provided address must be a registered signer otherwise an error is returned.
    pub fn set_default_signer(&mut self, address: Address) -> alloy_signer::Result<()> {
        if self.signers.contains_key(&address) {
            self.default = address;
            Ok(())
        } else {
            Err(alloy_signer::Error::message(format!(
                "{address} is not a registered signer. Use `register_default_signer`"
            )))
        }
    }

    /// Returns the default signer, or `None` if none has been registered.
    pub fn default_signer(&self) -> Option<Arc<dyn SeismicTxSigner>> {
        self.signer_by_address(self.default)
    }

    /// Get the signer for the given address.
    pub fn signer_by_address(&self, address: Address) -> Option<Arc<dyn SeismicTxSigner>> {
        self.signers.get(&address).cloned()
    }

    /// Returns `true` if `address` is registered as a post-quantum (ML-DSA-65) signer.
    pub fn is_pq_signer(&self, address: Address) -> bool {
        self.signers.get(&address).is_some_and(|s| s.is_pq())
    }

    /// Returns `true` if the default signer is a post-quantum (ML-DSA-65) signer.
    pub fn is_default_pq(&self) -> bool {
        self.is_pq_signer(self.default)
    }

    #[doc(alias = "sign_tx_inner")]
    pub(crate) async fn sign_transaction_inner(
        &self,
        sender: Address,
        tx: &mut dyn SignableTransaction<SeismicSignature>,
    ) -> alloy_signer::Result<SeismicSignature> {
        self.signer_by_address(sender)
            .ok_or_else(|| {
                alloy_signer::Error::other(format!("Missing signing credential for {sender}"))
            })?
            .sign_transaction(tx)
            .await
    }
}

impl<N: SeismicNetwork> NetworkWallet<N> for SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
{
    fn default_signer_address(&self) -> Address {
        self.default
    }

    fn has_signer_for(&self, address: &Address) -> bool {
        self.signers.contains_key(address)
    }

    fn signer_addresses(&self) -> impl Iterator<Item = Address> {
        self.signers.keys().copied()
    }

    #[doc(alias = "sign_tx_from")]
    async fn sign_transaction_from(
        &self,
        sender: Address,
        tx: N::UnsignedTx,
    ) -> alloy_signer::Result<N::TxEnvelope> {
        N::sign_transaction_from(self, sender, tx).await
    }
}

#[cfg(test)]
#[path = "wallet_tests.rs"]
mod tests;
