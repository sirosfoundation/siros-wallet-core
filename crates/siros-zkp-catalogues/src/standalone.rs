//! An approved, single-query presentation outside a wallet engine. The caller
//! authenticates the request and verifier, obtains consent and handles transport.
//! The wallet and verifier each supply their own session facts and clock.

use serde_json::{value::RawValue, Value};
use siros_mdoc::{stored::StoredMdoc, Handover, HandoverUri, SessionTranscript, Thumbprint};
use siros_openid4vp::{
    host::Timestamp,
    ids::{ClientId, Nonce, Origin},
    json::{Node, Object},
    request::Query,
    wallet::DerCertificate,
};
use siros_trust::{AdmittedIssuer, Certificate, IssuerChain, TrustStore};
use siros_zkp_req::{ReqSetIndex, ZkpFormats, ZkpReqQuery};

use crate::{
    attestation::SecretSeed,
    date::DateTime,
    policy,
    presenter::Session,
    prover::{ProofVerifier, Prover},
    registry::{Prepared, Presentation, Refusal, Shape},
    rulebook::NymAuthRulebook,
    signature::Signature,
    system::NymAuthSystem,
    verifier_id::VerifierIdForm,
    verify::{check_presentation, CheckedPresentation, Tolerance, Verified},
};

/// Binding facts of the channel the authenticated request arrived on (OpenID4VP B.2.6).
pub enum Channel<'a> {
    /// The exact response URI from the request.
    Redirect(&'a str),
    /// The actual calling origin reported by the DC API.
    DcApi(&'a str),
}

/// Build the signed verifier identity and the ISO 18013-5 transcript from the
/// original request. The key must be the one selected for response encryption.
///
/// # Errors
///
/// A binding fact is malformed or fails the rulebook's verifier identity policy.
pub fn session(
    client_id: &str,
    nonce: &str,
    channel: Channel<'_>,
    key: Thumbprint,
    form: VerifierIdForm,
    info: Option<&Node<'_>>,
    facts: Option<&Object<'static>>,
) -> Result<Session, &'static str> {
    let client_id = ClientId::parse(client_id).map_err(|_| "client_id_invalid")?;
    let nonce = Nonce::parse(nonce).map_err(|_| "nonce_malformed")?;
    let verifier_id =
        policy::stated_verifier_id(&client_id, form, info, facts).map_err(|error| error.code())?;
    let transcript = match channel {
        Channel::Redirect(uri) if !uri.is_empty() => SessionTranscript::of(&Handover::Redirect {
            client_id: &client_id,
            nonce: &nonce,
            response_uri: HandoverUri::new(uri),
            thumbprint: Some(key),
        }),
        Channel::Redirect(_) => return Err("response_uri_invalid"),
        Channel::DcApi(origin) => SessionTranscript::of(&Handover::DcApi {
            origin: &Origin::parse(origin).map_err(|_| "origin_invalid")?,
            nonce: &nonce,
            thumbprint: Some(key),
        }),
    }
    .map_err(|_| "session_transcript_unencodable")?;
    Ok(Session {
        transcript,
        verifier_id,
    })
}

/// The verifier's original request and the session to which its answer is bound.
pub struct Request {
    /// A single unchanged DCQL credential query.
    pub query: Value,
    /// The full client metadata, including the systems and proof backends offered.
    pub client_metadata: Value,
    /// Built from authenticated inputs with [`session`] or held by the engine.
    pub session: Session,
    /// Approved zero-based option. The holder must choose when there is more than one.
    pub option: Option<usize>,
}

/// Holder-side inputs. A copy borrows the same seed and trust store.
#[derive(Clone, Copy)]
pub struct Credential<'a> {
    /// Base64url IssuerSigned as issued.
    pub issuer_signed: &'a str,
    /// The credential's private opening.
    pub seed: &'a SecretSeed,
    /// The wallet's trusted authorities for OpenID4VP §6.1.1.
    pub issuer_trust_store: &'a TrustStore,
}

impl Request {
    /// Return a complete CBOR presentation using a local prover. The device signer
    /// receives the COSE signing bytes only after the approved option is prepared.
    ///
    /// # Errors
    ///
    /// Preparation, signing, proving or encoding failed.
    pub fn prove(
        &self,
        credential: Credential<'_>,
        enabled: &[NymAuthSystem],
        now: DateTime,
        sign: impl FnOnce(&[u8]) -> Result<Signature, &'static str>,
        prover: &dyn Prover<NymAuthRulebook>,
    ) -> Result<Vec<u8>, &'static str> {
        let prepared = self.prepare(credential, enabled, now)?;
        let signature = sign(prepared.data_to_sign().as_bytes())?;
        prepared
            .prove(&signature, prover)
            .map_err(|e| e.code())?
            .encode()
            .map_err(|_| "presentation_encode")
    }

    /// Verify CBOR against the verifier's original request and session, current
    /// clock and trust policy. Use [`Self::check`] first for lazy verifier loading.
    ///
    /// # Errors
    ///
    /// The request, chosen option, proof, issuer or freshness check failed.
    pub fn verify(
        &self,
        presentation: &[u8],
        now: DateTime,
        tolerance: Tolerance,
        trust_anchors: &[Certificate],
        verifier: &dyn ProofVerifier<NymAuthSystem>,
    ) -> Result<Verified<NymAuthSystem>, &'static str> {
        self.check(presentation)?
            .verify(&self.session, now, tolerance, trust_anchors, verifier)
            .map_err(|e| e.code())
    }

    /// Check whether this credential can answer the chosen option now. Runs the
    /// same checks as [`Self::prepare`] without signing or loading a circuit.
    ///
    /// # Errors
    ///
    /// Returns the first local refusal, including `age_out_of_range` for a failed
    /// age check. These details are private to the holder.
    pub fn can_prove(
        &self,
        credential: Credential<'_>,
        enabled: &[NymAuthSystem],
        now: DateTime,
    ) -> Result<NymAuthSystem, &'static str> {
        self.prepare_with(credential, enabled, now, None, Refusal::local_code)
            .map(|prepared| prepared.statement().system)
    }

    /// Prepare exactly the approved option using a locally enabled, offered system.
    /// The caller signs [`Prepared::data_to_sign`] and proves with [`Prepared::prove`]
    /// or the split [`Prepared::job`] and [`Prepared::assemble`] calls.
    ///
    /// # Errors
    ///
    /// The query, choice, credential or issuer fails a catalogue or protocol rule.
    pub fn prepare(
        &self,
        credential: Credential<'_>,
        enabled: &[NymAuthSystem],
        now: DateTime,
    ) -> Result<Prepared, &'static str> {
        self.prepare_with(credential, enabled, now, None, Refusal::code)
    }

    /// The deployed v0.4 presenter delegates option choice to the rulebook and
    /// allows either implementation shape. Only the original systems are eligible.
    ///
    /// # Errors
    ///
    /// As [`Self::prepare`], or the requested system is outside the legacy set.
    pub fn prepare_legacy(
        &self,
        credential: Credential<'_>,
        system: Option<NymAuthSystem>,
        shape: Shape,
        now: DateTime,
    ) -> Result<Prepared, &'static str> {
        let enabled = &NymAuthSystem::STABLE;
        if system.is_some_and(|s| !enabled.contains(&s)) {
            return Err("unknown_system");
        }
        self.prepare_with(
            credential,
            system
                .as_ref()
                .map_or(enabled.as_slice(), std::slice::from_ref),
            now,
            Some(shape),
            Refusal::code,
        )
    }

    fn prepare_with(
        &self,
        credential: Credential<'_>,
        enabled: &[NymAuthSystem],
        now: DateTime,
        legacy: Option<Shape>,
        code: fn(&Refusal) -> &'static str,
    ) -> Result<Prepared, &'static str> {
        let dcql = RawValue::from_string(format!(r#"{{"credentials":[{}]}}"#, self.query))
            .map_err(|_| "query_not_json")?;
        let queries = Query::read_all(&dcql).map_err(|_| "dcql_invalid")?;
        let query = queries.first().ok_or("dcql_invalid")?;
        let read = ZkpReqQuery::parse(query).map_err(|e| e.code())?;
        let formats =
            ZkpFormats::from_client_metadata(&self.client_metadata).map_err(|e| e.code())?;
        if legacy.is_none() && self.option.is_none() && read.options().len() > 1 {
            return Err("option_required");
        }
        let mdoc = StoredMdoc::parse(credential.issuer_signed).map_err(|e| e.code())?;
        let refusal = |error: Refusal| code(&error);
        let presentation =
            Presentation::read(legacy.unwrap_or(Shape::DEFAULT), &mdoc, read).map_err(refusal)?;
        let system = presentation
            .select_in(&formats, self.option, enabled)
            .map_err(refusal)?;
        let certs = mdoc.issuer_auth().x5chain();
        let chain = IssuerChain::parse(
            certs.first().as_bytes(),
            certs.certificates().skip(1).map(DerCertificate::as_bytes),
        )
        .map_err(|_| "issuer_chain_invalid")?;
        let at = Timestamp(u64::try_from(now.unix()).map_err(|_| "clock_invalid")?);
        let issuer =
            AdmittedIssuer::resolve(query, Some(&chain), credential.issuer_trust_store, at)
                .map_err(|_| "issuer_unadmitted")?;
        presentation
            .prepare(
                system,
                self.option,
                &formats,
                &issuer,
                credential.seed,
                &self.session,
                now,
            )
            .map_err(refusal)
    }

    /// Check structure and any expected option before loading a verifier (§4.1).
    /// Only [`CheckedPresentation::verify`] establishes trust, freshness and the proof.
    ///
    /// # Errors
    ///
    /// The presentation fails the verifier's own query or names another option.
    pub fn check(&self, presentation: &[u8]) -> Result<CheckedPresentation, &'static str> {
        let checked = check_presentation(&self.query, &self.client_metadata, presentation)
            .map_err(|error| error.code())?;
        if self
            .option
            .is_some_and(|expected| expected != checked.req_set().map_or(0, ReqSetIndex::value))
        {
            return Err("option_mismatch");
        }
        Ok(checked)
    }
}
