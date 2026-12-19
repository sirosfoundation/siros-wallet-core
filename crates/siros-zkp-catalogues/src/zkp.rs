//! Native proof operations for a host-selected set of nym_auth systems.
//! The caller supplies the clock, keys, trust and circuit source.

use crate::{
    artifact::{ArtifactPin, Pinned},
    date::DateTime,
    providers::{Provider, Providers},
    registry::Prepared,
    rulebook::NymAuthRulebook,
    signature::Signature,
    standalone::{Credential, Request},
    system::NymAuthSystem,
    verify::{CheckedPresentation, Tolerance, Verified},
    wire::ProofAnswer,
};
use siros_trust::Certificate;

/// A holder, verifier or engine proof host. Register native backends once and
/// load the selected archives on demand. The same installation controls all
/// operations. A host that needs only the catalogue can use [`Request`] directly.
pub struct Zkp {
    plugins: Vec<Provider<NymAuthRulebook>>,
    loaded: Providers<NymAuthRulebook>,
}

impl Zkp {
    /// Enable exactly the given providers. Registering a reader loads no circuits.
    ///
    /// # Errors
    /// Empty, duplicate or inconsistent registrations (zkp_req §§1.3, 4.3).
    pub fn new(
        plugins: impl IntoIterator<Item = Provider<NymAuthRulebook>>,
    ) -> Result<Self, &'static str> {
        let mut installed: Vec<Provider<NymAuthRulebook>> = Vec::new();
        for plugin in plugins {
            let system = plugin.system;
            if plugin.pin != &system.circuit_artifact().compressed
                || plugin.backends != system.backends()
                || installed.iter().any(|p| p.system == system)
            {
                return Err("invalid_plugins");
            }
            installed.push(plugin);
        }
        if installed.is_empty() {
            return Err("invalid_plugins");
        }
        Ok(Self {
            plugins: installed,
            loaded: Providers::default(),
        })
    }

    /// Restrict the compiled providers to a host's explicit system IDs.
    ///
    /// # Errors
    /// Unknown, empty or repeated IDs.
    pub fn with_systems(
        plugins: impl IntoIterator<Item = Provider<NymAuthRulebook>>,
        ids: &[String],
    ) -> Result<Self, &'static str> {
        let mut zkp = Self::new(plugins)?;
        zkp.plugins
            .retain(|p| ids.iter().any(|id| p.system.id().as_str() == id));
        if ids
            .iter()
            .any(|id| !zkp.systems().any(|s| s.id().as_str() == id))
        {
            return Err("unknown_system");
        }
        if ids.is_empty() || zkp.plugins.len() != ids.len() {
            return Err("invalid_plugins");
        }
        Ok(zkp)
    }

    /// Enabled systems, independent of which archives have been read.
    pub fn systems(&self) -> impl Iterator<Item = NymAuthSystem> + '_ {
        self.plugins.iter().map(|p| p.system)
    }

    fn provider(&self, system: NymAuthSystem) -> Result<&Provider<NymAuthRulebook>, &'static str> {
        self.plugins
            .iter()
            .find(|p| p.system == system)
            .ok_or("plugin_disabled")
    }

    /// The file the host needs to provide, or `None` if it is already loaded.
    ///
    /// # Errors
    /// The selected system is disabled. Never fetch an archive for a disabled system.
    pub fn circuit(
        &self,
        system: NymAuthSystem,
    ) -> Result<Option<&'static ArtifactPin>, &'static str> {
        let provider = self.provider(system)?;
        Ok((!self.loaded.contains(system)).then_some(provider.pin))
    }

    /// Check the supplied archive before installing it for both operations.
    ///
    /// # Errors
    /// Disabled system or incorrect size or digest. Prior data stays usable.
    pub fn load_circuit(
        &mut self,
        system: NymAuthSystem,
        bytes: Vec<u8>,
    ) -> Result<(), &'static str> {
        let loaded = self.provider(system)?.load(bytes).map_err(|e| e.code())?;
        self.loaded.install(loaded);
        Ok(())
    }

    /// Attach an archive already checked by a host's circuit source.
    ///
    /// # Errors
    /// The selected system is disabled or the archive was checked under another pin.
    pub fn load_pinned(&mut self, system: NymAuthSystem, file: Pinned) -> Result<(), &'static str> {
        let loaded = self.provider(system)?.open(file).map_err(|e| e.code())?;
        self.loaded.install(loaded);
        Ok(())
    }

    /// The checked readers, for a host using the split presenter or verifier.
    #[must_use]
    pub fn readers(&self) -> &Providers<NymAuthRulebook> {
        &self.loaded
    }

    /// Check the approved option and its assertions without signing or loading a circuit.
    ///
    /// # Errors
    /// A local compatibility reason. Do not send this diagnostic to the verifier.
    pub fn can_prove(
        &self,
        request: &Request,
        credential: Credential<'_>,
        now: DateTime,
    ) -> Result<NymAuthSystem, &'static str> {
        request.can_prove(credential, &self.systems().collect::<Vec<_>>(), now)
    }

    /// Prepare a proof for asynchronous signing or circuit loading.
    ///
    /// # Errors
    /// The holder's credential cannot satisfy the approved option.
    pub fn prepare(
        &self,
        request: &Request,
        credential: Credential<'_>,
        now: DateTime,
    ) -> Result<Prepared, &'static str> {
        request.prepare(credential, &self.systems().collect::<Vec<_>>(), now)
    }

    /// Return the complete CBOR presentation using a local signer.
    ///
    /// # Errors
    /// The request, credential, circuit, signature or proof fails.
    pub fn prove(
        &self,
        request: &Request,
        credential: Credential<'_>,
        now: DateTime,
        sign: impl FnOnce(&[u8]) -> Result<Signature, &'static str>,
    ) -> Result<Vec<u8>, &'static str> {
        let prepared = self.prepare(request, credential, now)?;
        if self.circuit(prepared.statement().system)?.is_some() {
            return Err("circuit_loader_required");
        }
        let signature = sign(prepared.data_to_sign().as_bytes())?;
        self.finish(&prepared, &signature)
    }

    /// Finish an approved proof after a device signer returns.
    ///
    /// # Errors
    /// The circuit, signature, proof or presentation encoding fails.
    pub fn finish(
        &self,
        prepared: &Prepared,
        signature: &Signature,
    ) -> Result<Vec<u8>, &'static str> {
        self.provider(prepared.statement().system)?;
        prepared
            .prove(signature, &self.loaded)
            .map_err(|e| e.code())?
            .encode()
            .map_err(|_| "presentation_encode")
    }

    /// Verify CBOR against the verifier's own session and issuer policy.
    ///
    /// # Errors
    /// The selected system, presentation, issuer, freshness or proof fails.
    pub fn verify(
        &self,
        request: &Request,
        presentation: &[u8],
        now: DateTime,
        tolerance: Tolerance,
        anchors: &[Certificate],
    ) -> Result<Verified<NymAuthSystem>, &'static str> {
        let checked = request.check(presentation)?;
        self.verify_checked(checked, &request.session, now, tolerance, anchors)
    }

    /// Verify the result of [`Request::check`] after asynchronous circuit loading.
    ///
    /// # Errors
    /// The system is disabled or verification fails.
    pub fn verify_checked(
        &self,
        checked: CheckedPresentation,
        session: &crate::presenter::Session,
        now: DateTime,
        tolerance: Tolerance,
        anchors: &[Certificate],
    ) -> Result<Verified<NymAuthSystem>, &'static str> {
        self.provider(checked.system())?;
        checked
            .verify(session, now, tolerance, anchors, &self.loaded)
            .map_err(|e| e.code())
    }

    /// Answer an engine job on the catalogue's local CBOR wire.
    ///
    /// # Errors
    /// The proof or refusal could not be encoded.
    pub fn answer(&self, job: &[u8]) -> Result<Vec<u8>, &'static str> {
        ProofAnswer::of(job, &self.loaded)
            .encode()
            .map_err(|_| "answer_unencodable")
    }
}
