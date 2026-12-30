//! Cross-crate checks that need both the SDK and the EVM.

use alloy_primitives::{Bytes, TxKind};
use revm::{context::TxEnv, primitives::hardfork::SpecId};
use seismic_alloy_consensus::{WireGas, ML_DSA_65_SIGNATURE_GAS};
use seismic_revm::{handler, SeismicSpecId, SeismicTransaction};

/// The SDK picks gas limits with [`WireGas`]; the node admits and charges transactions with
/// `seismic_revm::handler::validate_initial_tx_gas`. They must agree on every wire input.
#[test]
fn wire_gas_matches_the_evm_initial_gas_validation() {
    assert_eq!(ML_DSA_65_SIGNATURE_GAS, handler::ML_DSA_65_SIGNATURE_GAS);

    let spec: SpecId = SeismicSpecId::default().into();
    let wire_inputs: [Vec<u8>; 7] = [
        vec![],
        vec![0x00; 1],
        vec![0xff; 1],
        vec![0x00; 320],
        vec![0xff; 321],
        (0..1_000u32).map(|i| (i % 3) as u8).collect(),
        (0..4_133u32).map(|i| (i % 251) as u8).collect(),
    ];
    for wire_input in wire_inputs {
        for is_create in [false, true] {
            for signature_gas in [0, ML_DSA_65_SIGNATURE_GAS] {
                // The EVM executes the decrypted calldata and meters the signed wire input.
                let tx = SeismicTransaction::new(TxEnv {
                    kind: if is_create { TxKind::Create } else { TxKind::Call(Default::default()) },
                    gas_limit: u64::MAX,
                    data: Bytes::from_static(b"decrypted calldata, not what is metered"),
                    ..Default::default()
                })
                .with_wire_input(Some(Bytes::from(wire_input.clone())))
                .with_signature_gas(signature_gas);
                let evm = handler::validate_initial_tx_gas(&tx, spec).unwrap();

                let sdk = WireGas::new(&wire_input, is_create, signature_gas);
                assert_eq!(
                    (sdk.intrinsic, sdk.floor),
                    (evm.initial_gas, evm.floor_gas),
                    "len {} create {is_create} signature gas {signature_gas}",
                    wire_input.len()
                );

                // A gas limit one below the SDK's pool minimum is rejected by the EVM.
                let mut short = tx;
                short.base.gas_limit = sdk.pool_minimum() - 1;
                assert!(handler::validate_initial_tx_gas(&short, spec).is_err());
                short.base.gas_limit = sdk.pool_minimum();
                assert!(handler::validate_initial_tx_gas(&short, spec).is_ok());
            }
        }
    }
}
