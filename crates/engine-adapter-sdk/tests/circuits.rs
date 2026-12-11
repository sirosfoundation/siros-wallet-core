//! The mobile app's circuit sources, over in-memory callbacks. An app checks an artifact's size
//! and SHA-256 against the pin before use, and refuses one that does not match (the system
//! rulebooks, Section 8). The oracle is the tables of Section 8:
//!
//! - `systems/longfellow-nym_auth-0.7.md`: the file `nym_auth_mdoc_v07.lfa2.zst` has 152,142
//!   bytes and SHA-256 `218a72de…34bd`;
//! - `systems/longfellow-nym_auth-0.7-item.md`: the file `nym_auth_mdoc_v07_item.lfa2.zst` has
//!   2,579,703 bytes and SHA-256 `8f4da417…c173`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use engine_adapter_sdk::circuits::{
    circuit_artifact, CircuitDownload, CircuitError, CircuitFileError, CircuitFiles,
};
use sha2::{Digest, Sha256};

/// One system's artifact: its system identifier, the directory `fetch-artifacts.sh` writes, the
/// file name, its length and its SHA-256.
struct Artifact {
    system: &'static str,
    directory: &'static str,
    name: &'static str,
    bytes: usize,
    sha256: &'static str,
}

const ARTIFACTS: [Artifact; 2] = [
    Artifact {
        system:
            "urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd",
        directory: "longfellow-v07",
        name: "nym_auth_mdoc_v07.lfa2.zst",
        bytes: 152_142,
        sha256: "218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd",
    },
    Artifact {
        system:
            "urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173",
        directory: "longfellow-v07-item",
        name: "nym_auth_mdoc_v07_item.lfa2.zst",
        bytes: 2_579_703,
        sha256: "8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173",
    },
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The file `proving/scripts/fetch-artifacts.sh` fetched.
fn fetched(artifact: &Artifact) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../proving/artifacts")
        .join(artifact.directory)
        .join(artifact.name);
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
struct Mirror(&'static str, Vec<u8>);

impl CircuitDownload for Mirror {
    fn download(&self, name: String) -> Result<Option<Vec<u8>>, CircuitFileError> {
        Ok((name == self.0).then(|| self.1.clone()))
    }
}

#[test]
fn the_app_gets_only_the_pinned_file() {
    for artifact in &ARTIFACTS {
        let (system, name) = (artifact.system, artifact.name);
        let file = fetched(artifact);
        let mut flipped = file.clone();
        flipped[artifact.bytes / 2] ^= 0x01;

        let storage = Storage::default();
        storage.0.lock().unwrap().copy = Some((name.to_owned(), flipped.clone()));
        let answer = circuit_artifact(system.to_owned(), Some(Box::new(storage.clone())), None);
        assert_eq!(answer, Err(CircuitError::Pin), "{name}");
        let held = storage.0.lock().unwrap();
        assert_eq!(
            held.calls,
            [format!("read {name}"), format!("evict {name}")]
        );
        assert!(held.copy.is_none(), "{name}: the flipped copy is evicted");
        drop(held);

        let storage = Storage::default();
        storage.0.lock().unwrap().copy = Some((name.to_owned(), flipped));
        let bytes = circuit_artifact(
            system.to_owned(),
            Some(Box::new(storage.clone())),
            Some(Box::new(Mirror(name, file))),
        )
        .unwrap();
        assert_eq!(bytes.len(), artifact.bytes, "{name}");
        assert_eq!(hex(&Sha256::digest(&bytes)), artifact.sha256, "{name}");
        let held = storage.0.lock().unwrap();
        assert_eq!(
            held.calls,
            [
                format!("read {name}"),
                format!("evict {name}"),
                format!("keep {name}")
            ]
        );
        let (kept_name, kept) = held.copy.as_ref().unwrap();
        assert_eq!(kept_name, name);
        assert_eq!(
            hex(&Sha256::digest(kept)),
            artifact.sha256,
            "{name}: the download is kept"
        );
    }
}

#[test]
fn an_unknown_system_is_refused() {
    let unknown = "urn:circuits:sha256:00";
    assert_eq!(
        circuit_artifact(unknown.to_owned(), None, None),
        Err(CircuitError::UnknownSystem(unknown.to_owned()))
    );
}
