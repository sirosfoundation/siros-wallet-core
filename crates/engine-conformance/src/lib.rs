//! The vector runner: loads the `engine-vectors` repository's scenarios
//! and runs them against the engine core — the referee the plan names,
//! the container host the conformance runs use.
//!
//! Every vector is validated against the repository's
//! `vector-schema.json` before it runs; a schema violation fails the
//! run rather than passing silently. A go-observed vector past its
//! `review_by` refuses to gate unless it carries a `review_reason`
//! (the provenance sunset, the runner contract).
//!
//! The world holds only what the vector names. A missing or malformed
//! member fails the vector, and so does a response that is no JSON. A
//! member the runner does not build stops the vector from running.
//!
//! `ENGINE_VECTORS_DIR` overrides the search; the local default is the
//! sibling checkout `../../../engine-vectors` (three levels up from
//! `crates/engine-conformance`).

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

pub mod capabilities;
pub mod matchers;
pub mod runner;
pub mod schema;
pub mod script;
pub mod world;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The one entry of the vectors directory that is no vector: the JSON-RPC
/// vectors' provenance record (the vectors repository's README, §The
/// JSON-RPC vectors).
const PROVENANCE_FILE: &str = "PROVENANCE.txt";

/// Where the vectors repository is: the override, else the sibling
/// checkout.
pub fn repository_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("ENGINE_VECTORS_DIR") {
        return PathBuf::from(dir);
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.join("../../../engine-vectors")
}

/// The vectors repository at [`repository_dir`]. `Ok(None)` when nothing
/// exists at that path: the repository's vectors then do not run, as on a
/// machine without the sibling checkout.
///
/// # Errors
///
/// An empty `ENGINE_VECTORS_DIR`, or a path that exists as no directory or
/// that cannot be read. Each names the path and the cause.
pub fn repository() -> Result<Option<PathBuf>, String> {
    if std::env::var_os("ENGINE_VECTORS_DIR").is_some_and(|dir| dir.is_empty()) {
        return Err("ENGINE_VECTORS_DIR is set and empty".to_owned());
    }
    let dir = repository_dir();
    match std::fs::metadata(&dir) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(dir)),
        Ok(_) => Err(format!(
            "{}: the vectors repository is no directory",
            dir.display()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("{}: {err}", dir.display())),
    }
}

/// Where the schema lives: the repository's `vector-schema.json`.
pub fn schema_path() -> PathBuf {
    repository_dir().join("vector-schema.json")
}

/// Loads and validates every vector of the repository at [`repository`].
///
/// # Errors
///
/// No repository at [`repository_dir`], or any error of [`load_from`].
pub fn load() -> Result<Vec<script::VectorFile>, String> {
    match repository()? {
        Some(dir) => load_from(&dir),
        None => Err(format!(
            "{}: no vectors repository",
            repository_dir().display()
        )),
    }
}

/// Loads every vector of the repository at `repository` and validates it
/// against the repository's `vector-schema.json`, in file-name order.
/// Each entry of the `vectors` directory is a `.json` vector, except the
/// provenance record `PROVENANCE.txt`.
///
/// # Errors
///
/// The first unexpected state, naming its path and its cause:
/// - an unreadable or invalid schema;
/// - an unreadable `vectors` directory or directory entry;
/// - an entry that is no `.json` file, or that cannot be read;
/// - a file that is no JSON, violates the schema or does not deserialize;
/// - a `vectors` directory without a vector.
pub fn load_from(repository: &Path) -> Result<Vec<script::VectorFile>, String> {
    let schema_path = repository.join("vector-schema.json");
    let schema_text = std::fs::read_to_string(&schema_path)
        .map_err(|err| format!("{}: {err}", schema_path.display()))?;
    let schema: serde_json::Value = serde_json::from_str(&schema_text)
        .map_err(|err| format!("{}: not JSON — {err}", schema_path.display()))?;

    let dir = repository.join("vectors");
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|err| format!("{}: {err}", dir.display()))? {
        let entry = entry.map_err(|err| format!("{}: {err}", dir.display()))?;
        paths.push(entry.path());
    }
    paths.sort();

    let mut vectors = Vec::new();
    for path in paths {
        if path.file_name() == Some(OsStr::new(PROVENANCE_FILE)) {
            continue;
        }
        if path.extension() != Some(OsStr::new("json")) {
            return Err(format!(
                "{}: an entry of the vectors directory that is no .json vector",
                path.display()
            ));
        }
        let text =
            std::fs::read_to_string(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        let document: serde_json::Value = serde_json::from_str(&text)
            .map_err(|err| format!("{}: not JSON — {err}", path.display()))?;
        schema::validate(&schema, &document)
            .map_err(|errors| format!("{}: {errors:?}", path.display()))?;
        let vector: script::VectorFile = serde_json::from_value(document).map_err(|err| {
            format!(
                "{}: the vector does not deserialize — {err}",
                path.display()
            )
        })?;
        vectors.push(vector);
    }
    if vectors.is_empty() {
        return Err(format!("{}: no vector", dir.display()));
    }
    Ok(vectors)
}

/// Runs every vector of the repository at [`repository`] against the
/// WMP server deployment, returning the report. The pinned VP transcripts use the
/// match, consent and presentation ports of that deployment.
///
/// # Errors
///
/// Any error of [`load`]: a vector that cannot load fails the run.
pub fn run_all() -> Result<runner::Report, String> {
    let vectors = load()?;
    let mut report = runner::Report::default();
    for vector in &vectors {
        let verdict = runner::run_server_vector(vector);
        report.record(&vector.id, &vector.provenance, verdict);
    }
    Ok(report)
}
