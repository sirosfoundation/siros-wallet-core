//! The circuit artifacts of a server or headless host, kept as files in one directory.
//!
//! An app may obtain an artifact from any source: built in, local storage or a web location.
//! It checks the size and the SHA-256 against the pin before use
//! (`systems/longfellow-nym_auth-0.7-item.md`, Section 8). [`CircuitFiles`] is the store of a
//! host that reads its artifacts from the file system. A distribution file can be read under
//! its original name. Cache writes and evictions use only the digest-prefixed key, so another
//! system using that distribution filename cannot overwrite or evict the original. The store
//! answers at once, so `Sources::obtain_now` reads through it and gives a `Pinned` file.

use std::fs::{self, File};
use std::future::{ready, Ready};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use siros_zkp_catalogues::artifact::{
    ArtifactPin, CircuitSource, CircuitStore, Pinned, Unobtained,
};

/// A directory of cached or bundled circuit artifacts.
#[derive(Debug, Clone)]
pub struct CircuitFiles {
    directory: PathBuf,
}

impl CircuitFiles {
    /// The files of `directory`.
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// The path of a cached file followed by `suffix`. The pin's name must be one file name.
    fn path(&self, pin: &ArtifactPin, suffix: &str) -> Result<PathBuf, Unobtained> {
        let mut components = Path::new(pin.name).components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(_)), None) => {
                Ok(self.directory.join(format!("{}{suffix}", pin.cache_key())))
            }
            _ => Err(Unobtained::Failed(format!(
                "{:?} is no single file name",
                pin.name
            ))),
        }
    }

    /// The bytes of `pin`'s file. A file of another length is refused before its bytes are read.
    fn read(&self, pin: &ArtifactPin) -> Result<Vec<u8>, Unobtained> {
        let path = self.path(pin, "")?;
        match Self::read_path(&path, pin.len) {
            Err(Unobtained::Absent) => Self::read_path(&self.directory.join(pin.name), pin.len),
            result => result,
        }
    }

    fn read_path(path: &Path, expected: usize) -> Result<Vec<u8>, Unobtained> {
        let failed =
            |e: &dyn std::fmt::Display| Unobtained::Failed(format!("{}: {e}", path.display()));
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Unobtained::Absent),
            Err(e) => return Err(failed(&e)),
        };
        let len = file.metadata().map_err(|e| failed(&e))?.len();
        let len = usize::try_from(len).map_err(|e| failed(&e))?;
        if len != expected {
            return Err(Unobtained::Size { len });
        }
        let mut bytes = Vec::with_capacity(len);
        file.read_to_end(&mut bytes).map_err(|e| failed(&e))?;
        Ok(bytes)
    }

    /// Writes `pinned` to a partial file beside its own, then renames it into place. A reader
    /// sees the whole file or none.
    fn write(&self, pinned: &Pinned) -> Result<(), Unobtained> {
        let path = self.path(pinned.pin(), "")?;
        let partial = self.path(pinned.pin(), ".partial")?;
        let failed = |e: io::Error| Unobtained::Failed(format!("{}: {e}", path.display()));
        let mut file = File::create(&partial).map_err(failed)?;
        file.write_all(pinned.bytes()).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        fs::rename(&partial, &path).map_err(failed)
    }

    /// Removes `pin`'s file when the directory holds one.
    fn remove(&self, pin: &ArtifactPin) -> Result<(), Unobtained> {
        let path = self.path(pin, "")?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Unobtained::Failed(format!("{}: {e}", path.display()))),
        }
    }
}

impl CircuitSource for CircuitFiles {
    type Obtained<'a> = Ready<Result<Vec<u8>, Unobtained>>;

    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        ready(self.read(pin))
    }
}

impl CircuitStore for CircuitFiles {
    type Kept<'a> = Ready<Result<(), Unobtained>>;
    type Evicted<'a> = Ready<Result<(), Unobtained>>;

    fn keep<'a>(&'a self, pinned: &'a Pinned) -> Self::Kept<'a> {
        ready(self.write(pinned))
    }

    fn evict<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Evicted<'a> {
        ready(self.remove(pin))
    }
}
