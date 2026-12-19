//! The circuit artifacts a system rulebook pins, and where a host obtains them.
//!
//! A system rulebook "states its artifacts, pinned by hash, and how they are distributed"
//! (`zkp_req`, Section 4.3). An app may obtain an artifact from any source: built in, local
//! storage or a web location. It checks the size and the SHA-256 against the pin before use,
//! and refuses an artifact that does not match (`systems/longfellow-nym_auth-0.7-item.md`,
//! Section 8).
//!
//! [`Pinned::check`] is that check, and it alone makes a [`Pinned`]: every loader takes one, so
//! no unchecked byte reaches a circuit reader. A host implements [`CircuitSource`] over its own
//! effects. This crate performs none. [`Sources`] tries the host's store, then each mirror in
//! order, and evicts a stored copy that fails the check.

use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use crate::verifier_id::sha256;

/// A file a system rulebook pins in its artifact table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArtifactPin {
    /// The file name the rulebook gives.
    pub name: &'static str,
    /// Its length in bytes.
    pub len: usize,
    /// Its SHA-256.
    pub sha256: [u8; 32],
}

impl ArtifactPin {
    /// Checks `bytes` against the pin: the length first, then the SHA-256.
    ///
    /// # Errors
    ///
    /// [`Unobtained::Size`] for another length, [`Unobtained::Pin`] for another digest.
    pub fn check(&self, bytes: &[u8]) -> Result<(), Unobtained> {
        if bytes.len() != self.len {
            return Err(Unobtained::Size { len: bytes.len() });
        }
        if sha256(bytes) != self.sha256 {
            return Err(Unobtained::Pin);
        }
        Ok(())
    }

    /// A storage key that distinguishes different versions of the same filename.
    /// The filename remains the distribution path on a versioned mirror.
    #[must_use]
    pub fn cache_key(&self) -> String {
        format!("{}-{}", self.hex(), self.name)
    }

    /// The lowercase hex of [`Self::sha256`]: the suffix of a `urn:circuits:sha256:` system
    /// identifier (`zkp_req`, Section 4.3).
    #[must_use]
    pub fn hex(&self) -> String {
        self.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The circuit artifact of a system: the file as distributed, one zstd frame, and its
/// decompressed content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CircuitArtifact {
    /// The file as distributed.
    pub compressed: ArtifactPin,
    /// The decompressed content.
    pub content: ArtifactPin,
}

/// The field of an LFC2 circuit (`longfellow-libzk-v1`, "Field contexts").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitField {
    /// P-256's base field.
    P256,
    /// GF(2^128).
    Gf2_128,
}

impl CircuitField {
    /// The field id an LFC2 header states: 1 for P-256's base field, 4 for GF(2^128).
    #[must_use]
    pub fn lfc2_id(self) -> u64 {
        match self {
            Self::P256 => 1,
            Self::Gf2_128 => 4,
        }
    }
}

/// The LFA2 archive a system rulebook pins: its header and its entries, as Section 8's tables
/// give them. A Wallet and a Verifier read both circuits from the archive, and match each
/// circuit's recomputed id against the table (`systems/longfellow-nym_auth-0.7-item.md`,
/// Section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArchivePin {
    /// The creation time.
    pub created_at: &'static str,
    /// The author.
    pub author: &'static str,
    /// The generator.
    pub generator: &'static str,
    /// The SHA-256 of the entries' circuit ids, in order.
    pub combined_id: [u8; 32],
    /// The entries, in archive order: `hash`, then `sig`.
    pub entries: [EntryPin; 2],
}

/// One entry of an archive's table: where its circuit lies, and what the circuit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryPin {
    /// The offset of the LFC2 circuit in the decompressed archive.
    pub offset: usize,
    /// The circuit's field.
    pub field: CircuitField,
    /// The circuit id.
    pub circuit_id: [u8; 32],
    /// The LFC2 circuit: its entry name, length and SHA-256.
    pub lfc2: ArtifactPin,
    /// The inputs, the constant 1 included.
    pub inputs: u64,
    /// The public inputs, the constant 1 included.
    pub public_inputs: u64,
    /// The subfield boundary.
    pub subfield_boundary: u64,
    /// The layers.
    pub layers: u64,
}

/// Bytes whose length and SHA-256 equal a pin.
#[derive(Clone, PartialEq, Eq)]
pub struct Pinned {
    pin: &'static ArtifactPin,
    bytes: Arc<Vec<u8>>,
}

impl Pinned {
    /// The bytes `bytes`, once they match `pin`.
    ///
    /// # Errors
    ///
    /// [`Unobtained::Size`] or [`Unobtained::Pin`]: the bytes are not the pinned file.
    pub fn check(pin: &'static ArtifactPin, bytes: Vec<u8>) -> Result<Self, Unobtained> {
        pin.check(&bytes)?;
        Ok(Self {
            pin,
            bytes: Arc::new(bytes),
        })
    }

    /// The pin the bytes match.
    #[must_use]
    pub fn pin(&self) -> &'static ArtifactPin {
        self.pin
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, for a host that hands the checked file across a foreign interface.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        Arc::unwrap_or_clone(self.bytes)
    }
}

/// Shows the pin: the bytes are a public artifact, too long to log.
impl fmt::Debug for Pinned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pinned")
            .field("pin", &self.pin.name)
            .finish_non_exhaustive()
    }
}

/// Why a source gave no pinned artifact.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum Unobtained {
    /// The source holds no copy of the file.
    Absent,
    /// The source failed, for the host's reason.
    Failed(String),
    /// A synchronous host's source answered later than at once.
    Pending,
    /// The bytes have this length, another than the pin's.
    Size {
        /// The length of the bytes.
        len: usize,
    },
    /// The bytes have the pin's length and another SHA-256.
    Pin,
}

impl Unobtained {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Absent => "artifact_absent",
            Self::Failed(_) => "artifact_unavailable",
            Self::Pending => "artifact_pending",
            Self::Size { .. } => "artifact_size",
            Self::Pin => "artifact_pin",
        }
    }

    /// Whether the bytes arrived and failed the pin: a stored copy that fails it is evicted.
    #[must_use]
    pub fn is_mismatch(&self) -> bool {
        matches!(self, Self::Size { .. } | Self::Pin)
    }
}

/// Where a host obtains circuit artifacts. A host that reads storage or a bundle answers at
/// once with [`std::future::Ready`]. A host that downloads returns its pending fetch. The
/// caller awaits outside every synchronous step of the core.
pub trait CircuitSource {
    /// The pending answer.
    type Obtained<'a>: Future<Output = Result<Vec<u8>, Unobtained>> + 'a
    where
        Self: 'a;

    /// The bytes the source holds under `pin`'s file name, unchecked.
    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a>;
}

/// A source that also keeps copies: the host's storage.
pub trait CircuitStore: CircuitSource {
    /// The pending write.
    type Kept<'a>: Future<Output = Result<(), Unobtained>> + 'a
    where
        Self: 'a;

    /// The pending removal.
    type Evicted<'a>: Future<Output = Result<(), Unobtained>> + 'a
    where
        Self: 'a;

    /// Keeps `pinned` under its pin's file name.
    fn keep<'a>(&'a self, pinned: &'a Pinned) -> Self::Kept<'a>;

    /// Removes the copy held under `pin`'s file name.
    fn evict<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Evicted<'a>;
}

/// A borrowed source is the source.
impl<T: CircuitSource + ?Sized> CircuitSource for &T {
    type Obtained<'a>
        = T::Obtained<'a>
    where
        Self: 'a;

    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        (**self).obtain(pin)
    }
}

/// A borrowed store is the store.
impl<T: CircuitStore + ?Sized> CircuitStore for &T {
    type Kept<'a>
        = T::Kept<'a>
    where
        Self: 'a;
    type Evicted<'a>
        = T::Evicted<'a>
    where
        Self: 'a;

    fn keep<'a>(&'a self, pinned: &'a Pinned) -> Self::Kept<'a> {
        (**self).keep(pinned)
    }

    fn evict<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Evicted<'a> {
        (**self).evict(pin)
    }
}

/// A store that holds nothing, for a host that downloads every time.
#[derive(Debug, Clone, Copy)]
pub enum Nowhere {}

impl CircuitSource for Nowhere {
    type Obtained<'a> = std::future::Ready<Result<Vec<u8>, Unobtained>>;

    fn obtain<'a>(&'a self, _pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        match *self {}
    }
}

impl CircuitStore for Nowhere {
    type Kept<'a> = std::future::Ready<Result<(), Unobtained>>;
    type Evicted<'a> = std::future::Ready<Result<(), Unobtained>>;

    fn keep<'a>(&'a self, _pinned: &'a Pinned) -> Self::Kept<'a> {
        match *self {}
    }

    fn evict<'a>(&'a self, _pin: &'static ArtifactPin) -> Self::Evicted<'a> {
        match *self {}
    }
}

/// The host's configuration: its store first, then each mirror in order.
///
/// A stored copy that fails the pin is evicted, and the next source is tried. A mirror's copy
/// that passes is kept in the store. Each source is asked once. This is the cache-busted retry
/// of the browser presenter (siros-wallet-core #147 and #148) as one rule for every host.
#[derive(Debug, Clone)]
pub struct Sources<S, W> {
    stored: Option<S>,
    mirrors: Vec<W>,
}

impl<S: CircuitStore, W: CircuitSource> Sources<S, W> {
    /// The store `stored`, then the mirrors `mirrors` in order.
    pub fn new(stored: Option<S>, mirrors: Vec<W>) -> Self {
        Self { stored, mirrors }
    }

    /// The pinned file of `pin`, from the first source whose copy passes the check.
    ///
    /// # Errors
    ///
    /// The last source's [`Unobtained`] when no source gives a matching copy, and the store's
    /// error when an eviction or a write fails. [`Unobtained::Absent`] without sources.
    pub async fn obtain(&self, pin: &'static ArtifactPin) -> Result<Pinned, Unobtained> {
        let mut last = Unobtained::Absent;
        if let Some(store) = &self.stored {
            match checked(pin, store.obtain(pin).await) {
                Ok(pinned) => return Ok(pinned),
                Err(mismatch) if mismatch.is_mismatch() => {
                    store.evict(pin).await?;
                    last = mismatch;
                }
                Err(other) => last = other,
            }
        }
        for mirror in &self.mirrors {
            match checked(pin, mirror.obtain(pin).await) {
                Ok(pinned) => {
                    if let Some(store) = &self.stored {
                        store.keep(&pinned).await?;
                    }
                    return Ok(pinned);
                }
                Err(other) => last = other,
            }
        }
        Err(last)
    }

    /// [`Self::obtain`] for a synchronous host, whose sources answer at once.
    ///
    /// # Errors
    ///
    /// Those of [`Self::obtain`], and [`Unobtained::Pending`] when a source answers later.
    pub fn obtain_now(&self, pin: &'static ArtifactPin) -> Result<Pinned, Unobtained> {
        let mut obtaining = pin!(self.obtain(pin));
        match obtaining
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(answer) => answer,
            Poll::Pending => Err(Unobtained::Pending),
        }
    }
}

/// The source's answer, checked against `pin`.
fn checked(
    pin: &'static ArtifactPin,
    answer: Result<Vec<u8>, Unobtained>,
) -> Result<Pinned, Unobtained> {
    Pinned::check(pin, answer?)
}
