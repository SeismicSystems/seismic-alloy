use super::*;
use crate::ML_DSA_65_SIGNATURE_GAS;

#[test]
fn meters_zero_and_non_zero_bytes_floor_and_initcode() {
    assert_eq!(WireGas::new(&[], false, 0), WireGas { intrinsic: 21_000, floor: 21_000 });
    // 32 zero bytes: 4 gas each, floor 10 each.
    assert_eq!(WireGas::new(&[0; 32], false, 0), WireGas { intrinsic: 21_128, floor: 21_320 });
    // 32 non-zero bytes: 16 gas each, floor 40 each.
    assert_eq!(WireGas::new(&[0xff; 32], false, 0), WireGas { intrinsic: 21_512, floor: 22_280 });
    // A creation pays the higher base and 2 gas per 32-byte word, rounded up; the floor does
    // not change.
    assert_eq!(WireGas::new(&[0xab; 48], false, 0), WireGas { intrinsic: 21_768, floor: 22_920 });
    assert_eq!(WireGas::new(&[0xab; 48], true, 0), WireGas { intrinsic: 53_772, floor: 22_920 });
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
