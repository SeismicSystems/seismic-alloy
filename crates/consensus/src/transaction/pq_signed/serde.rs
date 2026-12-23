use super::{PqSignature, SeismicSignature, ML_DSA_65_SCHEME_NAME};
use alloy_primitives::{Bytes, Signature};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EthCompatSentinelJson {
    r: &'static str,
    s: &'static str,
    v: &'static str,
    y_parity: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MlDsa65JsonSer<'a> {
    r: &'static str,
    s: &'static str,
    v: &'static str,
    y_parity: &'static str,
    signature_scheme: &'static str,
    pq_public_key: &'a Bytes,
    pq_signature: &'a Bytes,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HumanReadableDe {
    MlDsa65 {
        #[serde(default, rename = "signatureScheme")]
        signature_scheme: Option<String>,
        #[serde(rename = "pqPublicKey")]
        public_key: Bytes,
        #[serde(rename = "pqSignature")]
        signature: Bytes,
    },
    SchemeOnly {
        #[serde(rename = "signatureScheme")]
        signature_scheme: String,
    },
    PartialPublicKey {
        #[serde(rename = "pqPublicKey")]
        _field: serde::de::IgnoredAny,
    },
    PartialSignature {
        #[serde(rename = "pqSignature")]
        _field: serde::de::IgnoredAny,
    },
    Ecdsa(Signature),
}

#[derive(Serialize, Deserialize)]
enum BinaryRepr {
    Ecdsa(Signature),
    MlDsa65(PqSignature),
}

fn decoded_pq<E: serde::de::Error>(pq: PqSignature) -> Result<SeismicSignature, E> {
    if !pq.has_valid_lengths() {
        return Err(E::custom("invalid ML-DSA-65 public key or signature width"));
    }
    Ok(SeismicSignature::MlDsa65(pq))
}

impl Serialize for SeismicSignature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if !serializer.is_human_readable() {
            let repr = match self {
                Self::Ecdsa(sig) => BinaryRepr::Ecdsa(*sig),
                Self::MlDsa65(pq) => BinaryRepr::MlDsa65(pq.clone()),
            };
            return repr.serialize(serializer);
        }
        match self {
            Self::Ecdsa(sig) => sig.serialize(serializer),
            Self::MlDsa65(pq) if pq.public_key().is_empty() && pq.signature().is_empty() => {
                EthCompatSentinelJson { r: "0x0", s: "0x0", v: "0x0", y_parity: "0x0" }
                    .serialize(serializer)
            }
            Self::MlDsa65(pq) => MlDsa65JsonSer {
                r: "0x0",
                s: "0x0",
                v: "0x0",
                y_parity: "0x0",
                signature_scheme: ML_DSA_65_SCHEME_NAME,
                pq_public_key: pq.public_key(),
                pq_signature: pq.signature(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SeismicSignature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if !deserializer.is_human_readable() {
            return match BinaryRepr::deserialize(deserializer)? {
                BinaryRepr::Ecdsa(sig) => Ok(Self::Ecdsa(sig)),
                BinaryRepr::MlDsa65(pq) => decoded_pq(pq),
            };
        }
        match HumanReadableDe::deserialize(deserializer)? {
            HumanReadableDe::MlDsa65 { signature_scheme, public_key, signature } => {
                if let Some(scheme) = signature_scheme {
                    if scheme != ML_DSA_65_SCHEME_NAME {
                        return Err(serde::de::Error::custom(format!(
                            "unsupported signatureScheme: {scheme}"
                        )));
                    }
                }
                decoded_pq(PqSignature::new(public_key, signature))
            }
            HumanReadableDe::SchemeOnly { signature_scheme } => {
                if signature_scheme == ML_DSA_65_SCHEME_NAME {
                    Err(serde::de::Error::custom(
                        "missing pqPublicKey or pqSignature for ml-dsa-65",
                    ))
                } else {
                    Err(serde::de::Error::custom(format!(
                        "unsupported signatureScheme: {signature_scheme}"
                    )))
                }
            }
            HumanReadableDe::PartialPublicKey { .. } | HumanReadableDe::PartialSignature { .. } => {
                Err(serde::de::Error::custom("incomplete PQ signature"))
            }
            HumanReadableDe::Ecdsa(sig) => Ok(Self::Ecdsa(sig)),
        }
    }
}
