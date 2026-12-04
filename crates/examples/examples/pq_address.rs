//! Prints the Seismic address of a BIP-39 mnemonic.
//!
//! The mnemonic is read from standard input so it stays out of shell history and the process
//! list:
//!
//! ```sh
//! cargo run -p seismic-examples --example pq_address            # account 0
//! cargo run -p seismic-examples --example pq_address -- 3       # account 3
//! ```
//!
//! Derivation: BIP-39 seed (empty passphrase), then BIP-32 along the fully hardened path
//! `m/44'/5124'/0'/0'/<index>'`. The 32-byte child key is the seed of the transaction signing key;
//! the address is `keccak256(public_key)[12..]`. Every level is hardened because a post-quantum
//! public key cannot derive child public keys.

use coins_bip32::prelude::SigningKey;
use coins_bip39::{English, Mnemonic};
use seismic_alloy_network::wallet::PqSigner;
use std::io::{self, BufRead};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let index: u32 = match std::env::args().nth(1) {
        Some(arg) => arg.parse()?,
        None => 0,
    };
    let path = format!("m/44'/5124'/0'/0'/{index}'");

    eprintln!("Enter the mnemonic, then press enter:");
    let mut phrase = String::new();
    io::stdin().lock().read_line(&mut phrase)?;

    let mnemonic = Mnemonic::<English>::new_from_phrase(phrase.trim())?;
    let child = mnemonic.derive_key(path.as_str(), None)?;
    let key: &SigningKey = child.as_ref();
    let signer = PqSigner::from_seed(&key.to_bytes().into());

    println!("path:    {path}");
    println!("address: {}", signer.address());
    Ok(())
}
