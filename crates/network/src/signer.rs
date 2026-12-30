use alloy_consensus::SignableTransaction;
use alloy_network::TxSigner;
use alloy_primitives::{Address, Signature, B256};
use alloy_signer::Signer;
use alloy_signer_local::PrivateKeySigner;
use seismic_alloy_consensus::{
    address_from_public_key, PqSignature, SeismicSignature, SEISMIC_TX_TYPE_ID,
};
use seismic_crypto::pq::{MlDsa65, SignatureScheme};

/// A transaction signer for the Seismic network (either ML-DSA-65 or ECDSA).
pub trait SeismicTxSigner: TxSigner<SeismicSignature> + Send + Sync {
    /// Returns `true` if this signer produces post-quantum (ML-DSA-65) signatures.
    fn is_pq(&self) -> bool;
}

/// A post-quantum (ML-DSA-65) signer holding a transaction signing key in memory.
///
/// This is the recommended default signer for Seismic. It signs EIP-2930 (`0x01`),
/// EIP-1559 (`0x02`), and Seismic (`0x4A`, with an empty authorization list) transactions,
/// and rejects Legacy (`0x00`), EIP-4844 (`0x03`), EIP-7702 (`0x04`), and non-empty
/// authorization lists.
#[derive(Clone)]
pub struct PqSigner {
    signing_key: <MlDsa65 as SignatureScheme>::SigningKey,
    address: Address,
}

impl PqSigner {
    /// Derive the signer from a 32-byte seed. Same seed, same signer.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, seismic_crypto::CryptoError> {
        let signing_key = MlDsa65::signing_key_from_seed(seed)?;
        let address = address_from_public_key(&MlDsa65::public_key(&signing_key));
        Ok(Self { signing_key, address })
    }

    /// The address of this signer's public key.
    pub const fn address(&self) -> Address {
        self.address
    }

    /// Signs `hash` with this signer's ML-DSA-65 key.
    pub fn sign_hash(&self, hash: &B256) -> Result<PqSignature, seismic_crypto::CryptoError> {
        PqSignature::sign(&self.signing_key, hash)
    }
}

impl std::fmt::Debug for PqSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigner").field("address", &self.address).finish()
    }
}

fn validate_pq_signable(
    tx: &dyn SignableTransaction<SeismicSignature>,
) -> alloy_signer::Result<()> {
    match tx.ty() {
        1 | 2 => Ok(()),
        SEISMIC_TX_TYPE_ID => {
            if tx.authorization_list().is_some_and(|list| !list.is_empty()) {
                return Err(alloy_signer::Error::other(
                    "ML-DSA-65 signer does not support non-empty authorization lists",
                ));
            }
            Ok(())
        }
        0 => {
            Err(alloy_signer::Error::other("ML-DSA-65 signer does not support Legacy transactions"))
        }
        3 => Err(alloy_signer::Error::other(
            "ML-DSA-65 signer does not support EIP-4844 transactions",
        )),
        4 => Err(alloy_signer::Error::other(
            "ML-DSA-65 signer does not support EIP-7702 transactions",
        )),
        other => Err(alloy_signer::Error::other(format!(
            "ML-DSA-65 signer does not support transaction type 0x{other:02x}"
        ))),
    }
}

#[async_trait::async_trait]
impl TxSigner<SeismicSignature> for PqSigner {
    fn address(&self) -> Address {
        self.address
    }

    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<SeismicSignature>,
    ) -> alloy_signer::Result<SeismicSignature> {
        validate_pq_signable(tx)?;
        self.sign_hash(&tx.signature_hash())
            .map(SeismicSignature::MlDsa65)
            .map_err(alloy_signer::Error::other)
    }
}

impl SeismicTxSigner for PqSigner {
    fn is_pq(&self) -> bool {
        true
    }
}

/// A classical Ethereum secp256k1 ECDSA signer wrapping any [`Signer<Signature>`]
/// (defaults to [`PrivateKeySigner`]).
///
/// Signs all transaction types supported on Seismic (`Legacy`, `EIP-2930`, `EIP-1559`,
/// `EIP-4844`, `EIP-7702`, and `Seismic` `0x4A` including authorization lists).
#[derive(Debug, Clone)]
pub struct EcdsaSigner<S = PrivateKeySigner> {
    inner: S,
}

impl<S> EcdsaSigner<S> {
    /// Wrap a classical ECDSA [`Signer`].
    pub const fn new(inner: S) -> Self {
        Self { inner }
    }

    /// Borrow the underlying ECDSA signer.
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// Unwrap the underlying ECDSA signer.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl From<PrivateKeySigner> for EcdsaSigner<PrivateKeySigner> {
    fn from(inner: PrivateKeySigner) -> Self {
        Self::new(inner)
    }
}

#[async_trait::async_trait]
impl<S> TxSigner<SeismicSignature> for EcdsaSigner<S>
where
    S: Signer<Signature> + Send + Sync,
{
    fn address(&self) -> Address {
        self.inner.address()
    }

    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<SeismicSignature>,
    ) -> alloy_signer::Result<SeismicSignature> {
        if let Some(chain_id) = self.inner.chain_id() {
            match tx.chain_id() {
                Some(tx_chain_id) if tx_chain_id != chain_id => {
                    return Err(alloy_signer::Error::TransactionChainIdMismatch {
                        signer: chain_id,
                        tx: tx_chain_id,
                    });
                }
                None => tx.set_chain_id(chain_id),
                _ => {}
            }
        }
        let sig = self.inner.sign_hash(&tx.signature_hash()).await?;
        Ok(SeismicSignature::Ecdsa(sig))
    }
}

impl<S> SeismicTxSigner for EcdsaSigner<S>
where
    S: Signer<Signature> + Send + Sync,
{
    fn is_pq(&self) -> bool {
        false
    }
}
