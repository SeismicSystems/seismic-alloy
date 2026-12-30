//! EIP-712 typed data decoding
use crate::SeismicSignature;
use alloy_dyn_abi::TypedData;

#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
/// An EIP-712 typed data request with a signature (ECDSA or ML-DSA-65).
#[derive(Debug, Clone)]
pub struct TypedDataRequest {
    /// The EIP-712 typed data
    pub data: TypedData,
    /// The signature (ECDSA or ML-DSA-65)
    pub signature: SeismicSignature,
}

#[cfg(feature = "serde")]
impl TypedDataRequest {
    /// Reconstruct a signed Seismic transaction from the canonical typed request.
    pub fn decode_tx(&self) -> Eip712Result<crate::SeismicSigned<crate::TxSeismic>> {
        use alloy_consensus::SignableTransaction;
        if !self.signature.has_valid_lengths() {
            return Err(Eip712Error::DecodeError("Invalid signature width".into()));
        }
        let tx = crate::TxSeismic::eip712_decode(&self.data)?;
        if !tx.is_eip712() {
            return Err(Eip712Error::InvalidType);
        }
        if self.signature.is_pq() && !tx.authorization_list.is_empty() {
            return Err(Eip712Error::DecodeError(
                "Post-quantum seismic transaction cannot carry an authorization list".into(),
            ));
        }
        Ok(SignableTransaction::<SeismicSignature>::into_signed(tx, self.signature.clone()))
    }
}

/// [EIP-712] decoding errors.
/// [EIP-712]: https://eips.ethereum.org/EIPS/eip-712
#[derive(Clone, Debug)]
#[non_exhaustive] // NB: non-exhaustive allows us to add a Custom variant later
pub enum Eip712Error {
    /// Error while decoding the typed data.
    DecodeError(String),
    /// Got an unexpected type flag while decoding.
    InvalidType,
}

/// Result type for [EIP-712] decoding.
pub type Eip712Result<T, E = Eip712Error> = core::result::Result<T, E>;

/// Decoding trait for [EIP-712] typed data.
///
/// [EIP-712]: https://eips.ethereum.org/EIPS/eip-712
pub trait Decodable712: Sized {
    /// Decode the typed data from the buffer.
    fn decode_712(buf: &TypedDataRequest) -> Eip712Result<Self>;
}

// This is included so that we can have a trait that includes Decodable712
// that can include EthereumTxEnvelope.
impl<T> Decodable712 for alloy_consensus::EthereumTxEnvelope<T> {
    fn decode_712(_: &TypedDataRequest) -> Eip712Result<Self> {
        Err(Eip712Error::InvalidType)
    }
}
