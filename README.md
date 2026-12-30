# Seismic-Alloy

A Rust toolkit that extends [Alloy](https://github.com/alloy-rs/alloy) (v1.1.0) to support the [Seismic](https://seismic.systems) network. Requires **Rust 1.82+**.

```toml
[dependencies]
seismic-alloy-provider = { git = "https://github.com/SeismicSystems/seismic-alloy" }
seismic-alloy-network = { git = "https://github.com/SeismicSystems/seismic-alloy" }
seismic-prelude = { git = "https://github.com/SeismicSystems/seismic-alloy" }
```

## Quick Example

```rust
use seismic_prelude::client::*;
use seismic_alloy_network::reth::SeismicReth;

sol! {
    #[sol(rpc)]
    contract SeismicCounter {
        function setNumber(suint256 newNumber) public;
        function isOdd() public view returns (bool);
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let signer: PrivateKeySigner = "0xYOUR_PRIVATE_KEY".parse()?;
    let wallet = SeismicWallet::<SeismicReth>::from(signer);
    let url = "https://gcp-1.seismictest.net/rpc".parse()?;

    let provider = SeismicProviderBuilder::new()
        .wallet(wallet)
        .connect_http(url)
        .await?;

    let contract = SeismicCounter::new(contract_address, &provider);

    // Shielded write -- setNumber has suint256, auto-encrypts
    contract.setNumber(U256::from(42).into())
        .send()
        .await?
        .get_receipt()
        .await?;

    // Shielded read -- isOdd has no shielded params, use .seismic()
    let is_odd = contract.isOdd().seismic().call().await?;

    // Transparent read -- standard eth_call (from address zeroed)
    let is_odd = contract.isOdd().call().await?;

    Ok(())
}
```

## Overview

Seismic is an EVM-compatible blockchain where smart contracts manage shielded state. Seismic-Alloy provides the transaction types, network abstractions, and provider implementations to interact with it.

Two key primitives:

- **Shielded writes** -- Calldata is encrypted client-side with AES-GCM under a secret encapsulated to the node's ML-KEM-768 (FIPS 203) TEE key before submission. The provider encodes the KEM ciphertext in the transaction. The receiving node decapsulates it and derives the matching AES key.
- **Signed reads** -- `eth_call` sent as a signed transaction so the node can verify the caller's identity (preventing `from` address spoofing). Seismic still supports standard `eth_call`, but the `from` field is zeroed out.

### Key Management

Each signed provider encapsulates **one ML-KEM-768 secret** to the node's TEE key (`seismic_getTeePublicKey`) at creation time. Every shielded transaction and signed read carries the resulting 1088-byte KEM ciphertext as `encapsulatedKey`; the secret derives the AES keys that encrypt calldata and decrypt responses. The secret lives for the lifetime of the provider and is **not automatically rotated**.

Each encrypted transaction has its own nonce. Recreating the provider establishes a new shared secret.

### Signatures

Transactions are signed with classical secp256k1 ECDSA (`EcdsaSigner`, all supported transaction types) or post-quantum ML-DSA-65 (FIPS 204, `PqSigner`). ML-DSA-65 is accepted only on EIP-2930 (`0x01`), EIP-1559 (`0x02`) and Seismic (`0x4A`, empty authorization list) transactions. Its wire form replaces `(yParity, r, s)` with one RLP list `[0x01, publicKey, signature]`, the sender is `keccak256(publicKey)[12..]`, and it adds 84,176 gas to the intrinsic gas and the EIP-7623 floor.

## Features

- **Seismic transaction type (0x4A)** -- Extends standard Ethereum transaction types with encryption metadata and a mandatory signed `gasPayment` selector: Auto, Native, or Token(address). Requests default to Auto; explicit selection never falls back. See the [fresh-chain wire/JSON/EIP-712 specification](docs/gas-payment.md).
- **Auto-encryption for shielded functions** -- A function is "shielded" if any of its parameters use shielded types (`suint256`, `saddress`, `sbool`, `sbytes`, `sbytesN`). The `sol!` macro detects this and auto-encrypts the entire calldata via `ShieldedCallBuilder` -- `.call()` and `.send()` work directly
- **`.seismic()` call builder** -- `contract.method().seismic().call()` / `.send()` for non-shielded functions that need encryption
- **`SeismicProviderBuilder`** -- Typestate builder for signed (wallet) and unsigned (read-only) providers over HTTP or WebSocket
- **Automatic encryption** -- Filler pipeline handles ML-KEM-768 encapsulation, AES-GCM encryption, and response decryption
- **SecurityParams** -- Per-call `.expires_at()`, `.recent_block_hash()`, `.encryption_nonce()` overrides
- **EIP-712 support** -- `.eip712()` for browser wallet compatibility (MetaMask)
- **Precompile helpers** -- Encode/decode/call wrappers for Seismic's 6 custom precompiles (RNG, ECDH, AES-GCM encrypt/decrypt, HKDF, secp256k1 sign)
- **Full Alloy compatibility** -- All standard `Provider` methods work unchanged

## Project Structure

This is a Cargo workspace with six crates. Each crate is an **additive companion** to its
upstream `alloy-*` counterpart — not a cargo-patch replacement. Both coexist as separate
dependencies in downstream repos (e.g. seismic-reth depends on both `alloy-consensus` and
`seismic-alloy-consensus`).

| Crate       | Upstream counterpart | What it adds                                                                  |
| ----------- | -------------------- | ----------------------------------------------------------------------------- |
| `consensus` | `alloy-consensus`    | `TxSeismic` (type 74), `SeismicTxEnvelope`, `SeismicTypedTransaction`         |
| `genesis`   | `alloy-genesis`      | `Genesis`/`GenesisAccount` with `FlaggedStorage` (private storage at genesis) |
| `network`   | `alloy-network`      | `SeismicNetwork` trait, `SeismicFoundry` (sanvil) and `SeismicReth` impls     |
| `provider`  | `alloy-provider`     | `SeismicSignedProvider`/`SeismicUnsignedProvider` with encryption support     |
| `rpc-types` | `alloy-rpc-types`    | Seismic-specific RPC types (receipts, requests, genesis, block simulation)    |
| `examples`  | —                    | Runnable examples (basic_contract, eip712, precompiles, etc.)                 |
| `prelude`   | —                    | Convenience re-exports of the above                                           |

**Dependency chain**: `consensus` → `network` → `provider`

## Prerequisites

- **sanvil**: Required for running provider tests and examples (see below)

## Building

```bash
cargo build                # Debug build
cargo build --release      # Release build
cargo check                # Fast validation without building
```

## Running Tests

The provider tests require `sanvil` (Seismic Anvil) in `$PATH` or `$HOME/.seismic/bin/`. Install via [sfoundryup](https://docs.seismic.systems/getting-started/publish-your-docs#install-the-local-development-suite).

```bash
cargo test --workspace                  # Full test suite
cargo test -p seismic-alloy-provider    # Provider tests only
cargo test -p seismic-alloy-consensus   # Consensus tests only
```

## Code Quality

```bash
cargo +nightly fmt --all                         # Format code
cargo +nightly fmt --all --check                 # Check formatting (CI)
RUSTFLAGS="-D warnings" cargo check --all-targets  # Warnings as errors (CI)
```

## Documentation

Full API documentation is available at [docs.seismic.systems](https://docs.seismic.systems).

## Resources

- [Seismic Documentation](https://docs.seismic.systems)
- [Alloy Documentation](https://alloy.rs)

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## Contributing

Contributions are welcome! Please ensure:

- All tests pass (`cargo test --workspace`)
- Code is formatted (`cargo +nightly fmt --all`)
- No warnings (`RUSTFLAGS="-D warnings" cargo check --all-targets`)
