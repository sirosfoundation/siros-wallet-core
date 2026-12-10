//! The read and the write that [`FileSessionStore`](crate::session::FileSessionStore)
//! and [`FileInvitationStore`](crate::invitation::FileInvitationStore) share:
//! one JSON object per file, keyed by identifier.

use std::io::Write as _;
use std::path::Path;

use rustc_hash::FxHashMap;
use serde::de::DeserializeOwned;
use serde::Serialize;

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

/// What a file store's edit did to its records, with the edit's answer.
pub(crate) enum Edit<T> {
    /// The edit changed the records, which the store then writes.
    Changed(T),
    /// The edit left the records as they were, so nothing is written.
    Unchanged(T),
}

impl Edit<usize> {
    /// A removal of `count` records.
    pub(crate) fn of(count: usize) -> Self {
        if count == 0 {
            Self::Unchanged(0)
        } else {
            Self::Changed(count)
        }
    }
}

/// Why a store file does not save.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WriteError {
    /// The records do not encode as JSON.
    #[error("encode: {0}")]
    Encode(serde_json::Error),
    /// A step before the rename failed, so the store file holds the old
    /// records.
    #[error("{step} {path}: {source}")]
    Io {
        /// The step: write, sync or rename.
        step: &'static str,
        /// The file of the step.
        path: String,
        /// The failure.
        source: std::io::Error,
    },
    /// The rename put the new records in place, and the directory did not
    /// sync. The store file holds the new records until a power loss.
    #[error("sync the directory {path}: {source}")]
    Unsynced {
        /// The directory.
        path: String,
        /// The failure.
        source: std::io::Error,
    },
}

impl WriteError {
    /// Whether the store file holds the new records.
    pub(crate) fn replaced(&self) -> bool {
        matches!(self, Self::Unsynced { .. })
    }
}

/// Writes `records` to `path` so that a power loss leaves either the old
/// file or the new one, whole:
///
/// 1. it writes `<path>.tmp` and syncs it;
/// 2. it renames that file over `path`;
/// 3. on unix, it syncs the directory, which makes the rename durable.
///
/// A store answers its caller only after step 3. A store whose write
/// failed at step 3 keeps the new records in memory, as the file does, and
/// answers the error.
pub(crate) fn write_map<V: Serialize>(
    path: &Path,
    records: &FxHashMap<String, V>,
) -> Result<(), WriteError> {
    let bytes = serde_json::to_vec(records).map_err(WriteError::Encode)?;
    let tmp = path.with_extension("tmp");
    let io = |step: &'static str, at: &Path| {
        let path = at.display().to_string();
        move |source| WriteError::Io { step, path, source }
    };
    // The file closes at the block's end, before the rename: Windows refuses to rename an open
    // file. A target whose `File` holds no handle, wasm32's, closes nothing.
    {
        let mut file = std::fs::File::create(&tmp).map_err(io("write", &tmp))?;
        file.write_all(&bytes).map_err(io("write", &tmp))?;
        file.sync_all().map_err(io("sync", &tmp))?;
    }
    std::fs::rename(&tmp, path).map_err(io("rename", path))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) | None => Path::new("."),
    };
    sync_directory(directory).map_err(|source| WriteError::Unsynced {
        path: directory.display().to_string(),
        source,
    })
}

/// Syncs `directory`, so that a rename inside it survives a power loss.
#[cfg(unix)]
fn sync_directory(directory: &Path) -> std::io::Result<()> {
    std::fs::File::open(directory)?.sync_all()
}

/// This platform offers no portable directory sync, so the write skips
/// step 3. The rename's durability is then the platform's.
#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> std::io::Result<()> {
    Ok(())
}
