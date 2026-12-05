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
    pub fn from_pq_seed(seed: &[u8; 32]) -> Self {
        Self::new(PqSigner::from_seed(seed))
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

    /// Get the default signer.
    pub fn default_signer(&self) -> Arc<dyn SeismicTxSigner> {
        self.signers.get(&self.default).cloned().expect("invalid signer")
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
mod tests {
    use super::*;
    use crate::SeismicReth;
    use alloy_consensus::{
        transaction::SignerRecoverable, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
    };
    use alloy_eip7702::{Authorization, SignedAuthorization};
    use alloy_network::TxSigner;
    use alloy_primitives::U256;
    use alloy_signer_local::PrivateKeySigner;
    use seismic_alloy_consensus::{SeismicTypedTransaction, TxSeismic, TxSeismicElements};

    fn pq_signer() -> PqSigner {
        PqSigner::from_seed(&[7u8; 32])
    }

    fn ecdsa_signer() -> EcdsaSigner<PrivateKeySigner> {
        let pk: PrivateKeySigner =
            "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".parse().unwrap();
        EcdsaSigner::new(pk)
    }

    #[tokio::test]
    async fn pq_signer_accepts_2930_1559_and_empty_auth_seismic() {
        let signer = pq_signer();
        let mut tx2930 = TxEip2930 { chain_id: 5124, ..Default::default() };
        let sig = signer.sign_transaction(&mut tx2930).await.unwrap();
        assert!(sig.is_pq());

        let mut tx1559 = TxEip1559 { chain_id: 5124, ..Default::default() };
        let sig = signer.sign_transaction(&mut tx1559).await.unwrap();
        assert!(sig.is_pq());

        let mut tx_seismic_v0 = TxSeismic { chain_id: 5124, ..Default::default() };
        let sig = signer.sign_transaction(&mut tx_seismic_v0).await.unwrap();
        assert!(sig.is_pq());

        let mut tx_seismic_v2 = TxSeismic {
            chain_id: 5124,
            seismic_elements: TxSeismicElements { message_version: 2, ..Default::default() },
            ..Default::default()
        };
        let sig = signer.sign_transaction(&mut tx_seismic_v2).await.unwrap();
        assert!(sig.is_pq());
    }

    #[tokio::test]
    async fn pq_signer_rejects_legacy_4844_7702_and_auth_lists() {
        let signer = pq_signer();

        let mut legacy = TxLegacy { chain_id: Some(5124), ..Default::default() };
        assert!(signer.sign_transaction(&mut legacy).await.is_err());

        let mut tx4844 = TxEip4844 { chain_id: 5124, ..Default::default() };
        assert!(signer.sign_transaction(&mut tx4844).await.is_err());

        let mut tx7702 = TxEip7702 { chain_id: 5124, ..Default::default() };
        assert!(signer.sign_transaction(&mut tx7702).await.is_err());

        let auth = SignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::from(5124),
                address: Address::repeat_byte(0x11),
                nonce: 0,
            },
            0,
            U256::from(1),
            U256::from(1),
        );

        let mut seismic_v0_auth = TxSeismic {
            chain_id: 5124,
            authorization_list: vec![auth.clone()],
            ..Default::default()
        };
        assert!(signer.sign_transaction(&mut seismic_v0_auth).await.is_err());

        let mut seismic_v2_auth = TxSeismic {
            chain_id: 5124,
            seismic_elements: TxSeismicElements { message_version: 2, ..Default::default() },
            authorization_list: vec![auth],
            ..Default::default()
        };
        assert!(signer.sign_transaction(&mut seismic_v2_auth).await.is_err());
    }

    #[tokio::test]
    async fn ecdsa_signer_signs_all_transaction_types() {
        let signer = ecdsa_signer();
        let addr = signer.address();
        let wallet = SeismicWallet::<SeismicReth>::new(signer);
        assert!(!wallet.is_default_pq());

        let legacy = SeismicTypedTransaction::Legacy(TxLegacy {
            chain_id: Some(5124),
            gas_limit: 21_000,
            ..Default::default()
        });
        let env = wallet.sign_transaction_from(addr, legacy).await.unwrap();
        assert!(env.signature().is_ecdsa());
        assert_eq!(env.recover_signer().unwrap(), addr);

        let tx2930 = SeismicTypedTransaction::Eip2930(TxEip2930 {
            chain_id: 5124,
            gas_limit: 21_000,
            ..Default::default()
        });
        let env = wallet.sign_transaction_from(addr, tx2930).await.unwrap();
        assert!(env.signature().is_ecdsa());
        assert_eq!(env.recover_signer().unwrap(), addr);

        let tx1559 = SeismicTypedTransaction::Eip1559(TxEip1559 {
            chain_id: 5124,
            gas_limit: 21_000,
            ..Default::default()
        });
        let env = wallet.sign_transaction_from(addr, tx1559).await.unwrap();
        assert!(env.signature().is_ecdsa());
        assert_eq!(env.recover_signer().unwrap(), addr);

        let tx7702 = SeismicTypedTransaction::Eip7702(TxEip7702 {
            chain_id: 5124,
            gas_limit: 21_000,
            ..Default::default()
        });
        let env = wallet.sign_transaction_from(addr, tx7702).await.unwrap();
        assert!(env.signature().is_ecdsa());
        assert_eq!(env.recover_signer().unwrap(), addr);

        let auth = SignedAuthorization::new_unchecked(
            Authorization {
                chain_id: U256::from(5124),
                address: Address::repeat_byte(0x11),
                nonce: 0,
            },
            0,
            U256::from(1),
            U256::from(1),
        );
        let tx_seismic = SeismicTypedTransaction::Seismic(TxSeismic {
            chain_id: 5124,
            gas_limit: 100_000,
            seismic_elements: TxSeismicElements { message_version: 2, ..Default::default() },
            authorization_list: vec![auth],
            ..Default::default()
        });
        let env = wallet.sign_transaction_from(addr, tx_seismic).await.unwrap();
        assert!(env.signature().is_ecdsa());
        assert_eq!(env.recover_signer().unwrap(), addr);
        assert!(SeismicReth::to_typed_data_request(&env).is_none());
    }

    #[tokio::test]
    async fn wallet_supports_mixed_pq_and_ecdsa_signers() {
        let pq = pq_signer();
        let pq_addr = pq.address();
        let ecdsa = ecdsa_signer();
        let ecdsa_addr = ecdsa.address();

        let mut wallet = SeismicWallet::<SeismicReth>::new(pq);
        wallet.register_signer(ecdsa);

        assert!(wallet.is_pq_signer(pq_addr));
        assert!(!wallet.is_pq_signer(ecdsa_addr));

        let tx = SeismicTypedTransaction::Eip1559(TxEip1559 {
            chain_id: 5124,
            gas_limit: 200_000,
            ..Default::default()
        });
        let pq_env = wallet.sign_transaction_from(pq_addr, tx.clone()).await.unwrap();
        assert!(pq_env.signature().is_pq());
        assert_eq!(pq_env.recover_signer().unwrap(), pq_addr);

        let ecdsa_env = wallet.sign_transaction_from(ecdsa_addr, tx).await.unwrap();
        assert!(ecdsa_env.signature().is_ecdsa());
        assert_eq!(ecdsa_env.recover_signer().unwrap(), ecdsa_addr);
    }
}
