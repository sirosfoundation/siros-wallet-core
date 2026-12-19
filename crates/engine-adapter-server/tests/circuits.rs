//! The file store of a host that proves natively. An app checks an artifact's size and SHA-256
//! against the pin before use, and refuses one that does not match
//! (`systems/longfellow-nym_auth-0.7.md`, Section 8). The oracle is Section 8's table: the file
//! `nym_auth_mdoc_v07.lfa2.zst` has 152,142 bytes and SHA-256 `218a72de…34bd`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};

use engine_adapter_server::circuits::CircuitFiles;
use sha2::{Digest, Sha256};
use siros_zkp_catalogues::artifact::{Sources, Unobtained};
use siros_zkp_catalogues::system::NymAuthSystem;

const NAME: &str = "nym_auth_mdoc_v07.lfa2.zst";
const BYTES: usize = 152_142;
const SHA256: &str = "218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The file `proving/scripts/fetch-artifacts.sh` fetched.
fn fetched() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../proving/artifacts/longfellow-v07")
        .join(NAME);
    fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            path.display()
        )
    })
}

/// An empty directory under the test's scratch space.
fn empty(name: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    if directory.exists() {
        fs::remove_dir_all(&directory).unwrap();
    }
    fs::create_dir_all(&directory).unwrap();
    directory
}

fn files(directory: &Path) -> CircuitFiles {
    CircuitFiles::new(directory.to_path_buf())
}

#[test]
fn a_flipped_file_is_evicted_and_the_pinned_file_obtained() {
    let pin = &NymAuthSystem::LongfellowV07.circuit_artifact().compressed;
    let key = format!("{SHA256}-{NAME}");
    let file = fetched();
    let mut flipped = file.clone();
    flipped[BYTES / 2] ^= 0x01;
    let stored = empty("circuit_files_stored");
    let mirror = empty("circuit_files_mirror");

    fs::write(stored.join(&key), &flipped).unwrap();
    let alone = Sources::new(Some(files(&stored)), Vec::<CircuitFiles>::new());
    assert_eq!(alone.obtain_now(pin), Err(Unobtained::Pin));
    assert!(!stored.join(&key).exists(), "the flipped copy is evicted");

    fs::write(stored.join(&key), &file[..BYTES - 1]).unwrap();
    assert_eq!(
        alone.obtain_now(pin),
        Err(Unobtained::Size { len: BYTES - 1 })
    );
    assert!(!stored.join(&key).exists(), "the short copy is evicted");

    fs::write(stored.join(&key), &flipped).unwrap();
    fs::write(mirror.join(NAME), &file).unwrap();
    let both = Sources::new(Some(files(&stored)), vec![files(&mirror)]);
    let pinned = both.obtain_now(pin).unwrap();
    assert_eq!(pinned.bytes().len(), BYTES);
    assert_eq!(hex(&Sha256::digest(pinned.bytes())), SHA256);
    let kept = fs::read(stored.join(&key)).unwrap();
    assert_eq!(
        hex(&Sha256::digest(&kept)),
        SHA256,
        "the mirror's copy is kept"
    );

    let pinned = alone.obtain_now(pin).unwrap();
    assert_eq!(
        hex(&Sha256::digest(pinned.bytes())),
        SHA256,
        "the kept copy reads back"
    );
}

/// A bundled artifact can keep its distribution name even when a host adds
/// a system using the same name with a different pin (zkp_req §4.3).
#[test]
fn a_new_circuit_never_evicts_the_previous_bundle() {
    let dir = empty("circuit_files_bundle");
    let file = fetched();
    fs::write(dir.join(NAME), &file).unwrap();
    let source = Sources::new(Some(files(&dir)), Vec::<CircuitFiles>::new());
    let v2 = &NymAuthSystem::LongfellowV2.circuit_artifact().compressed;
    assert_eq!(source.obtain_now(v2), Err(Unobtained::Size { len: BYTES }));
    let v1 = &NymAuthSystem::LongfellowV07.circuit_artifact().compressed;
    assert_eq!(source.obtain_now(v1).unwrap().bytes(), file);
}
