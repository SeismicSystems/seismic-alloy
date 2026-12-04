//! A wallet capable of signing any transaction for the Seismic network.
use crate::seismic_network::SeismicNetwork;
use alloy_consensus::SignableTransaction;
use alloy_network::{NetworkWallet, TxSigner};
use alloy_primitives::{map::AddressHashMap, Address, B256};
use seismic_alloy_consensus::{address_from_public_key, PqSignature};
use seismic_crypto::pq::{SignatureScheme, TxSignatureScheme, TxSigningKey};
use std::sync::Arc;

/// A signer holding a transaction signing key in memory.
#[derive(Clone)]
pub struct PqSigner {
    signing_key: TxSigningKey,
    address: Address,
}

impl PqSigner {
    /// Derive the signer from a 32-byte seed. Same seed, same signer.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = TxSignatureScheme::signing_key_from_seed(seed);
        let address = address_from_public_key(&TxSignatureScheme::public_key(&signing_key));
        Self { signing_key, address }
    }

    /// The address of this signer's public key.
    pub const fn address(&self) -> Address {
        self.address
    }

    /// Signs `hash` with this signer's key.
    pub fn sign_hash(&self, hash: &B256) -> PqSignature {
        PqSignature::sign(&self.signing_key, hash)
    }
}

impl std::fmt::Debug for PqSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigner").field("address", &self.address).finish()
    }
}

#[async_trait::async_trait]
impl TxSigner<PqSignature> for PqSigner {
    fn address(&self) -> Address {
        self.address
    }

    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<PqSignature>,
    ) -> alloy_signer::Result<PqSignature> {
        Ok(self.sign_hash(&tx.signature_hash()))
    }
}

/// A wallet capable of signing any transaction for the Seismic network.
#[derive(Clone)]
pub struct SeismicWallet<N: SeismicNetwork>
where
    N::UnsignedTx: Send + Sync,
{
    default: Address,
    signers: AddressHashMap<Arc<dyn TxSigner<PqSignature> + Send + Sync>>,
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
        f.debug_struct("EthereumWallet")
            .field("default_signer", &self.default)
            .field("credentials", &self.signers.len())
            .finish()
    }
}

impl<N: SeismicNetwork, S> From<S> for SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
    S: TxSigner<PqSignature> + Send + Sync + 'static,
{
    fn from(signer: S) -> Self {
        Self::new(signer)
    }
}

impl<N: SeismicNetwork> SeismicWallet<N>
where
    N::UnsignedTx: Send + Sync,
{
    /// Create a new signer with the given signer as the default signer.
    pub fn new<S>(signer: S) -> Self
    where
        S: TxSigner<PqSignature> + Send + Sync + 'static,
    {
        let mut this = Self::default();
        this.register_default_signer(signer);
        this
    }

    /// Register a new signer on this object. This signer will be used to sign
    /// [`TransactionRequest`] and [`TypedTransaction`] object that specify the
    /// signer's address in the `from` field.
    ///
    /// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
    pub fn register_signer<S>(&mut self, signer: S)
    where
        S: TxSigner<PqSignature> + Send + Sync + 'static,
    {
        self.signers.insert(signer.address(), Arc::new(signer));
    }

    /// Register a new signer on this object, and set it as the default signer.
    /// This signer will be used to sign [`TransactionRequest`] and
    /// [`TypedTransaction`] objects that do not specify a signer address in the
    /// `from` field.
    ///
    /// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
    pub fn register_default_signer<S>(&mut self, signer: S)
    where
        S: TxSigner<PqSignature> + Send + Sync + 'static,
    {
        self.default = signer.address();
        self.register_signer(signer);
    }

    /// Sets the default signer to the given address.
    ///
    /// The default signer is used to sign [`TransactionRequest`] and [`TypedTransaction`] objects
    /// that do not specify a signer address in the `from` field.
    ///
    /// The provided address must be a registered signer otherwise an error is returned.
    ///
    /// If you're looking to add a new signer and set it as default, use
    /// [`EthereumWallet::register_default_signer`].
    ///
    /// [`TransactionRequest`]: alloy_rpc_types_eth::TransactionRequest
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

    /// Get the default signer.
    pub fn default_signer(&self) -> Arc<dyn TxSigner<PqSignature> + Send + Sync + 'static> {
        self.signers.get(&self.default).cloned().expect("invalid signer")
    }

    /// Get the signer for the given address.
    pub fn signer_by_address(
        &self,
        address: Address,
    ) -> Option<Arc<dyn TxSigner<PqSignature> + Send + Sync + 'static>> {
        self.signers.get(&address).cloned()
    }

    #[doc(alias = "sign_tx_inner")]
    pub(crate) async fn sign_transaction_inner(
        &self,
        sender: Address,
        tx: &mut dyn SignableTransaction<PqSignature>,
    ) -> alloy_signer::Result<PqSignature> {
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
