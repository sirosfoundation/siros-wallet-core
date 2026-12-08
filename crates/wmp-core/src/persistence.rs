//! The read that [`FileSessionStore`](crate::session::FileSessionStore) and
//! [`FileInvitationStore`](crate::invitation::FileInvitationStore) share: one
//! JSON object per file, keyed by identifier.

use rustc_hash::FxHashMap;
use serde::de::DeserializeOwned;

/// Why a store file does not load.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadError {
    /// The file exists and does not read.
    #[error("read: {0}")]
    Read(std::io::Error),
    /// The file holds no JSON object of the store's records.
    #[error("parse: {0}")]
    Parse(serde_json::Error),
}

/// Reads the records a file store keeps at `path`. An absent file is the
/// empty store.
pub(crate) fn read_map<V: DeserializeOwned>(
    path: &std::path::Path,
) -> Result<FxHashMap<String, V>, ReadError> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(ReadError::Parse),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(FxHashMap::default()),
        Err(err) => Err(ReadError::Read(err)),
    }
}
