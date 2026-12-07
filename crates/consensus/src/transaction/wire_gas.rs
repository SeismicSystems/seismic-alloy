//! Gas that the transaction pool and the EVM require of a transaction for the input bytes it
//! carries on the wire.
//!
//! This mirrors `seismic_revm::handler::validate_initial_tx_gas` (Prague rules: EIP-2028 calldata
//! pricing, the EIP-7623 floor, EIP-3860 initcode metering, and the signature gas added to both
//! the intrinsic gas and the floor). Access lists are not charged on Seismic.

use alloy_eips::eip7623::{transaction_floor_cost, STANDARD_TOKEN_COST};

/// EIP-7623 tokens per non-zero input byte (EIP-2028: 16 gas at [`STANDARD_TOKEN_COST`]).
///
/// `alloy_eips::eip7623::NON_ZERO_BYTE_MULTIPLIER` is the pre-Istanbul ratio (17), so neither it
/// nor `tokens_in_calldata` can be used here.
const NON_ZERO_BYTE_TOKENS: u64 = 4;

/// Base gas of a call transaction.
const CALL_BASE_GAS: u64 = 21_000;

/// Base gas of a contract-creation transaction.
const CREATE_BASE_GAS: u64 = 53_000;

/// EIP-3860 gas per 32-byte word of initcode.
const INITCODE_WORD_GAS: u64 = 2;

/// Intrinsic gas and EIP-7623 floor of a transaction's wire input.
///
/// The wire input is the `input` field as signed: the ciphertext of a Seismic (`0x4A`)
/// transaction, the calldata of any other type. Authorization lists are not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WireGas {
    /// Gas charged before execution starts.
    pub intrinsic: u64,
    /// EIP-7623 floor: the least gas the transaction is charged, whatever it executes.
    pub floor: u64,
}

impl WireGas {
    /// Meters `wire_input`.
    ///
    /// `signature_gas` is the gas of the scheme that signs the transaction: `0` for ECDSA,
    /// [`ML_DSA_65_SIGNATURE_GAS`](crate::ML_DSA_65_SIGNATURE_GAS) for ML-DSA-65.
    pub fn new(wire_input: &[u8], is_create: bool, signature_gas: u64) -> Self {
        let zero_bytes = wire_input.iter().filter(|byte| **byte == 0).count();
        Self::from_byte_counts(zero_bytes, wire_input.len() - zero_bytes, is_create, signature_gas)
    }

    /// The most any wire input of `wire_input_len` bytes can require: every byte non-zero.
    ///
    /// For callers that know the length of an input but not yet its bytes.
    pub const fn upper_bound(wire_input_len: usize, is_create: bool, signature_gas: u64) -> Self {
        Self::from_byte_counts(0, wire_input_len, is_create, signature_gas)
    }

    /// The least gas limit the pool and the EVM accept: `max(intrinsic, floor)`.
    pub const fn pool_minimum(&self) -> u64 {
        if self.intrinsic > self.floor {
            self.intrinsic
        } else {
            self.floor
        }
    }

    const fn from_byte_counts(
        zero_bytes: usize,
        non_zero_bytes: usize,
        is_create: bool,
        signature_gas: u64,
    ) -> Self {
        let tokens = zero_bytes as u64 + non_zero_bytes as u64 * NON_ZERO_BYTE_TOKENS;
        let base = if is_create {
            CREATE_BASE_GAS + INITCODE_WORD_GAS * (zero_bytes + non_zero_bytes).div_ceil(32) as u64
        } else {
            CALL_BASE_GAS
        };
        Self {
            intrinsic: (base + tokens * STANDARD_TOKEN_COST).saturating_add(signature_gas),
            floor: transaction_floor_cost(tokens).saturating_add(signature_gas),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ML_DSA_65_SIGNATURE_GAS;

    #[test]
    fn meters_zero_and_non_zero_bytes_floor_and_initcode() {
        assert_eq!(WireGas::new(&[], false, 0), WireGas { intrinsic: 21_000, floor: 21_000 });
        // 32 zero bytes: 4 gas each, floor 10 each.
        assert_eq!(WireGas::new(&[0; 32], false, 0), WireGas { intrinsic: 21_128, floor: 21_320 });
        // 32 non-zero bytes: 16 gas each, floor 40 each.
        assert_eq!(
            WireGas::new(&[0xff; 32], false, 0),
            WireGas { intrinsic: 21_512, floor: 22_280 }
        );
        // A creation pays the higher base and 2 gas per 32-byte word, rounded up; the floor does
        // not change.
        assert_eq!(
            WireGas::new(&[0xab; 48], false, 0),
            WireGas { intrinsic: 21_768, floor: 22_920 }
        );
        assert_eq!(
            WireGas::new(&[0xab; 48], true, 0),
            WireGas { intrinsic: 53_772, floor: 22_920 }
        );
    }

    #[test]
    fn signature_gas_is_added_to_intrinsic_and_floor() {
        for input in [&[][..], &[0; 40], &[1; 40]] {
            let ecdsa = WireGas::new(input, false, 0);
            let pq = WireGas::new(input, false, ML_DSA_65_SIGNATURE_GAS);
            assert_eq!(pq.intrinsic, ecdsa.intrinsic + ML_DSA_65_SIGNATURE_GAS);
            assert_eq!(pq.floor, ecdsa.floor + ML_DSA_65_SIGNATURE_GAS);
            assert_eq!(pq.pool_minimum(), ecdsa.pool_minimum() + ML_DSA_65_SIGNATURE_GAS);
        }
    }

    #[test]
    fn pool_minimum_is_the_larger_of_intrinsic_and_floor() {
        // A call is floor-bound as soon as it has input.
        let call = WireGas::new(&[1; 100], false, 0);
        assert!(call.floor > call.intrinsic);
        assert_eq!(call.pool_minimum(), call.floor);
        // A small creation is intrinsic-bound.
        let create = WireGas::new(&[1; 100], true, 0);
        assert!(create.intrinsic > create.floor);
        assert_eq!(create.pool_minimum(), create.intrinsic);
    }

    #[test]
    fn upper_bound_covers_every_input_of_that_length() {
        for is_create in [false, true] {
            for len in [0, 1, 31, 32, 33, 500] {
                let bound = WireGas::upper_bound(len, is_create, ML_DSA_65_SIGNATURE_GAS);
                assert_eq!(bound, WireGas::new(&vec![1; len], is_create, ML_DSA_65_SIGNATURE_GAS));
                let zeros = WireGas::new(&vec![0; len], is_create, ML_DSA_65_SIGNATURE_GAS);
                assert!(bound.intrinsic >= zeros.intrinsic && bound.floor >= zeros.floor);
            }
        }
    }
}
