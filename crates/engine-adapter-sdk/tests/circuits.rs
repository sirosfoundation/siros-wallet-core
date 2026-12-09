//! The mobile app's circuit sources, over in-memory callbacks. An app checks an artifact's size
//! and SHA-256 against the pin before use, and refuses one that does not match
//! (`systems/longfellow-nym_auth-0.7.md`, Section 8). The oracle is Section 8's table: the file
//! `nym_auth_mdoc_v07.lfa2.zst` has 152,142 bytes and SHA-256 `218a72de…34bd`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use engine_adapter_sdk::circuits::{
    circuit_artifact, CircuitDownload, CircuitError, CircuitFileError, CircuitFiles,
};
use sha2::{Digest, Sha256};

const SYSTEM: &str =
    "urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd";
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
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            path.display()
        )
    })
}

/// The app's storage: one copy per file name, and the calls it received.
#[derive(Default)]
struct Held {
    copy: Option<(String, Vec<u8>)>,
    calls: Vec<String>,
}

#[derive(Clone, Default)]
struct Storage(Arc<Mutex<Held>>);

impl CircuitFiles for Storage {
    fn read(&self, name: String) -> Result<Option<Vec<u8>>, CircuitFileError> {
        let mut held = self.0.lock().unwrap();
        held.calls.push(format!("read {name}"));
        Ok(held
            .copy
            .as_ref()
            .filter(|(held, _)| *held == name)
            .map(|(_, bytes)| bytes.clone()))
    }

    fn keep(&self, name: String, bytes: Vec<u8>) -> Result<(), CircuitFileError> {
        let mut held = self.0.lock().unwrap();
        held.calls.push(format!("keep {name}"));
        held.copy = Some((name, bytes));
        Ok(())
    }

    fn evict(&self, name: String) -> Result<(), CircuitFileError> {
        let mut held = self.0.lock().unwrap();
        held.calls.push(format!("evict {name}"));
        held.copy = None;
        Ok(())
    }
}

/// A mirror that serves one file under its name.
struct Mirror(Vec<u8>);

impl CircuitDownload for Mirror {
    fn download(&self, name: String) -> Result<Option<Vec<u8>>, CircuitFileError> {
        Ok((name == NAME).then(|| self.0.clone()))
    }
}

#[test]
fn the_app_gets_only_the_pinned_file() {
    let file = fetched();
    let mut flipped = file.clone();
    flipped[BYTES / 2] ^= 0x01;

    let storage = Storage::default();
    storage.0.lock().unwrap().copy = Some((NAME.to_owned(), flipped.clone()));
    let answer = circuit_artifact(SYSTEM.to_owned(), Some(Box::new(storage.clone())), None);
    assert_eq!(answer, Err(CircuitError::Pin));
    let held = storage.0.lock().unwrap();
    assert_eq!(
        held.calls,
        [format!("read {NAME}"), format!("evict {NAME}")]
    );
    assert!(held.copy.is_none(), "the flipped copy is evicted");
    drop(held);

    let storage = Storage::default();
    storage.0.lock().unwrap().copy = Some((NAME.to_owned(), flipped));
    let bytes = circuit_artifact(
        SYSTEM.to_owned(),
        Some(Box::new(storage.clone())),
        Some(Box::new(Mirror(file))),
    )
    .unwrap();
    assert_eq!(bytes.len(), BYTES);
    assert_eq!(hex(&Sha256::digest(&bytes)), SHA256);
    let held = storage.0.lock().unwrap();
    assert_eq!(
        held.calls,
        [
            format!("read {NAME}"),
            format!("evict {NAME}"),
            format!("keep {NAME}")
        ]
    );
    let (name, kept) = held.copy.as_ref().unwrap();
    assert_eq!(name, NAME);
    assert_eq!(hex(&Sha256::digest(kept)), SHA256, "the download is kept");
}

#[test]
fn an_unknown_system_is_refused() {
    let unknown = "urn:circuits:sha256:00";
    assert_eq!(
        circuit_artifact(unknown.to_owned(), None, None),
        Err(CircuitError::UnknownSystem(unknown.to_owned()))
    );
}
