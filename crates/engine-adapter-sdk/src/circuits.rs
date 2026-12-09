//! The circuit artifacts of a mobile app: its bundle or its storage, and an optional download.
//!
//! An app may obtain an artifact from any source: built in, local storage or a web location.
//! It checks the size and the SHA-256 against the pin before use, and refuses an artifact that
//! does not match (`systems/longfellow-nym_auth-0.7-item.md`, Section 8). [`circuit_artifact`]
//! obtains a system's file through the app's callbacks. It answers only bytes that match the
//! system's pin. The callbacks answer synchronously, so the app calls it on a worker thread.

use std::fmt;
use std::future::{ready, Ready};

use siros_zkp_catalogues::artifact::{
    ArtifactPin, CircuitSource, CircuitStore, Pinned, Sources, Unobtained,
};
use siros_zkp_catalogues::system::NymAuthSystem;

/// Why an app callback gave no answer.
#[derive(uniffi::Error, Clone, Debug, PartialEq, Eq)]
pub enum CircuitFileError {
    /// The app could not complete the call, for this reason.
    Failed(String),
}

impl fmt::Display for CircuitFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

/// An exception the app's callback raised outside its declared errors.
impl From<uniffi::UnexpectedUniFFICallbackError> for CircuitFileError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed(e.reason)
    }
}

/// The app's copies of circuit artifacts, in its bundle or its storage, by file name.
#[uniffi::export(callback_interface)]
pub trait CircuitFiles: Send + Sync {
    /// The bytes the app holds under `name`, or `None` when it holds no such file.
    fn read(&self, name: String) -> Result<Option<Vec<u8>>, CircuitFileError>;

    /// Keeps `bytes` under `name`: a downloaded file that matched its pin.
    fn keep(&self, name: String, bytes: Vec<u8>) -> Result<(), CircuitFileError>;

    /// Removes the copy held under `name`: a copy that failed its pin.
    fn evict(&self, name: String) -> Result<(), CircuitFileError>;
}

/// The app's download of a circuit artifact from its mirrors, by file name.
#[uniffi::export(callback_interface)]
pub trait CircuitDownload: Send + Sync {
    /// The bytes of the file `name`, or `None` when no mirror holds it.
    fn download(&self, name: String) -> Result<Option<Vec<u8>>, CircuitFileError>;
}

/// Why no pinned artifact was obtained.
#[derive(uniffi::Error, Clone, Debug, PartialEq, Eq)]
pub enum CircuitError {
    /// The identifier names no system of the catalogue.
    UnknownSystem(String),
    /// No source holds the file.
    Absent,
    /// A source failed, for the app's reason.
    Failed(String),
    /// A source answered later than at once.
    Pending,
    /// The bytes have this length, another than the pin's.
    Size(u64),
    /// The bytes have the pin's length and another SHA-256.
    Pin,
}

impl fmt::Display for CircuitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSystem(id) => write!(f, "no system {id}"),
            Self::Absent => f.write_str("artifact_absent"),
            Self::Failed(reason) => write!(f, "artifact_unavailable: {reason}"),
            Self::Pending => f.write_str("artifact_pending"),
            Self::Size(len) => write!(f, "artifact_size: {len} bytes"),
            Self::Pin => f.write_str("artifact_pin"),
        }
    }
}

impl From<Unobtained> for CircuitError {
    fn from(e: Unobtained) -> Self {
        match e {
            Unobtained::Absent => Self::Absent,
            Unobtained::Failed(reason) => Self::Failed(reason),
            Unobtained::Pending => Self::Pending,
            Unobtained::Size { len } => Self::Size(len as u64),
            Unobtained::Pin => Self::Pin,
        }
    }
}

/// A callback's answer as a source's: no file is [`Unobtained::Absent`].
fn answered(answer: Result<Option<Vec<u8>>, CircuitFileError>) -> Result<Vec<u8>, Unobtained> {
    match answer {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => Err(Unobtained::Absent),
        Err(e) => Err(Unobtained::Failed(e.to_string())),
    }
}

/// The app's files as the store of [`Sources`].
struct AppFiles(Box<dyn CircuitFiles>);

impl CircuitSource for AppFiles {
    type Obtained<'a> = Ready<Result<Vec<u8>, Unobtained>>;

    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        ready(answered(self.0.read(pin.name.to_owned())))
    }
}

impl CircuitStore for AppFiles {
    type Kept<'a> = Ready<Result<(), Unobtained>>;
    type Evicted<'a> = Ready<Result<(), Unobtained>>;

    fn keep<'a>(&'a self, pinned: &'a Pinned) -> Self::Kept<'a> {
        ready(
            self.0
                .keep(pinned.pin().name.to_owned(), pinned.bytes().to_vec())
                .map_err(|e| Unobtained::Failed(e.to_string())),
        )
    }

    fn evict<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Evicted<'a> {
        ready(
            self.0
                .evict(pin.name.to_owned())
                .map_err(|e| Unobtained::Failed(e.to_string())),
        )
    }
}

/// The app's download as a mirror of [`Sources`].
struct AppDownload(Box<dyn CircuitDownload>);

impl CircuitSource for AppDownload {
    type Obtained<'a> = Ready<Result<Vec<u8>, Unobtained>>;

    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        ready(answered(self.0.download(pin.name.to_owned())))
    }
}

/// The circuit artifact of the system `system_id`, as its system rulebook pins it (Section 8).
///
/// The app's `files` answer first, then its `download`. A held copy that fails the pin is
/// evicted. A downloaded copy that matches is kept in `files`. The answer is the file's bytes,
/// for the app's prover of that system.
///
/// # Errors
///
/// [`CircuitError::UnknownSystem`] for an identifier of no system. Otherwise the last source's
/// error when no source gives a matching copy, and the app's error when a keep or an eviction
/// fails.
#[uniffi::export]
pub fn circuit_artifact(
    system_id: String,
    files: Option<Box<dyn CircuitFiles>>,
    download: Option<Box<dyn CircuitDownload>>,
) -> Result<Vec<u8>, CircuitError> {
    let system = NymAuthSystem::ALL
        .into_iter()
        .find(|system| system.id().as_str() == system_id)
        .ok_or(CircuitError::UnknownSystem(system_id))?;
    let sources = Sources::new(
        files.map(AppFiles),
        download.map(AppDownload).into_iter().collect(),
    );
    let pinned = sources.obtain_now(&system.circuit_artifact().compressed)?;
    Ok(pinned.into_bytes())
}
