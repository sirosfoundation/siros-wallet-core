//! Writes the wmp-js interop vectors: the Rust-side fixtures that a TS
//! implementation (`TsMlsProvider`, ts-mls) must join and decrypt. The two
//! implementations then agree on the RFC 9420 wire contract through WMP's
//! base64url shapes.
//!
//! ```text
//! cargo run -p wmp-mls --example interop_vectors
//! ```
//!
//! The example overwrites `tests/vectors/wmp-mls-interop.json`. Fresh keys
//! make a new Welcome and a new ciphertext on each run. The TS side
//! (wmp-js) then runs `TsMlsProvider.processWelcome` on the Welcome and
//! `decrypt` on the ciphertext.

use std::error::Error;
use std::io::Write as _;

use wmp_core::mls::MlsProvider as _;
use wmp_mls::OpenMlsProvider;

/// The vectors file.
const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/wmp-mls-interop.json"
);

/// The suite of the vectors: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
/// (RFC 9420 §17.1).
const CIPHER_SUITE: i64 = 0x0001;

fn main() -> Result<(), Box<dyn Error>> {
    // A creates a group, and B's package joins it. The Welcome and one
    // ciphertext of A land in the vectors.
    let a = OpenMlsProvider::for_identity("wallet-a")?;
    let b = OpenMlsProvider::for_identity("wallet-b")?;

    let (group_id, _) = a.create_group(CIPHER_SUITE, "", &[])?;
    let package = b.generate_key_package(CIPHER_SUITE)?;
    let (_commit, welcome) = a.add_member(&group_id, &package.key_package)?;

    let plaintext = b"the wmp-mls interop vector: A encrypts, TS decrypts".to_vec();
    let (ciphertext, epoch) = a.encrypt(&group_id, &plaintext)?;
    if welcome.is_empty() || ciphertext.is_empty() {
        return Err("the provider answered an empty Welcome or ciphertext".into());
    }

    let vectors = serde_json::json!({
        "version": 1,
        "note": "the wmp-mls interop vectors: A (Rust, openmls 0.10.0-rc.1) mints; the TS implementation joins by the Welcome and decrypts the ciphertext",
        "cipher_suite": CIPHER_SUITE,
        "welcome": welcome,
        "ciphertext": ciphertext,
        "epoch": epoch,
        "plaintext": plaintext,
    });
    let mut file = std::fs::File::create(VECTORS)?;
    serde_json::to_writer_pretty(&mut file, &vectors)?;
    writeln!(file)?;
    file.sync_all()?;
    println!("wrote {VECTORS}");
    Ok(())
}
