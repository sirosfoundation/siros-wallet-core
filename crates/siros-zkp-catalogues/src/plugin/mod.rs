//! The `zkp_req` format plug-in of the core's flows: a nym_auth credential answers a `zkp_req`
//! Credential Query (`zkp_req`, Sections 1 to 6).
//!
//! Phase 1 reads the query and matches the wallet's nym_auth credentials:
//! - [`ZkpReq`]'s `query` refuses a query that breaks `zkp_req`, the function catalogue or
//!   nym_auth's policy, each as `invalid_request` (`zkp_req`, Section 5).
//! - The query's options are its `_req_sets`, each holding its `_req` indexes as the core's items.
//! - A credential's layout selects the system that proves over it, the first the Verifier lists
//!   (nym_auth 0.7, "Systems"). An option answers when that system pairs with it (Section 1.3).
//! - The card shows one row per `_req` item.
//!
//! Phase 2 reads the query again with the authenticated Verifier, whose `verifier_id` it derives
//! (nym_auth rulebook, "Verifier identity"). It revalidates each credential at the platform's
//! clock, then presents a `ZkpPresentation` of the proof the host's prover makes (Sections 4,
//! 6.1).
//!
//! [`Registered`] holds a nym_auth credential under the format `zkp_req`, its IssuerSigned in the
//! [`DOCUMENT`] the plug-in reads. No `mso_mdoc` query matches a credential of that format
//! (nym_auth rulebook, "Non-disclosure").
//!
//! Its host modules (design doc, decision 13):
//! - the core's `Platform`;
//! - [`NymSecrets`], the seeds and the issuer trust store for the wallet's registrations.
//!
//! The device key's signature and the proof are effects of phase 2 (design decision D2). The
//! presentation asks for the signature (`SignAsk`). Once the keystore answers, it asks the
//! host's prover for the proof (`FormatAsk`): the input is the prover's job on the wire, and the
//! answer is the prover's on the wire ([`crate::wire`]). A host that links a
//! `Prover<NymAuthRulebook>` answers with [`crate::wire::ProofAnswer::of`].

mod option;
mod query;
mod registration;
mod text;

use std::borrow::Cow;
use std::error::Error;

use siros_explain::Explain;
use siros_openid4vp::detail;
use siros_openid4vp::host::{AnsweredContext, AnsweredQuery, FormatHost, Has, Platform, Timestamp};
use siros_openid4vp::ids::{CredentialId, CredentialType, FormatId, FormatName, InvalidId};
use siros_openid4vp::json::Node;
use siros_openid4vp::known_object;
use siros_openid4vp::plugins::{
    Detail, Fault, Format, FormatQuery, Member, Statements, ViewAdditions, ViewTypes,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::Query;
use siros_openid4vp::routing::QueryContext;
use siros_openid4vp::rows::Env;
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::Placement;
use siros_syntax::AllOf;

use crate::attestation::SecretSeed;
use crate::date::Date;
use crate::system::NymAuthSystem;
use crate::verifier_id::VerifierIdForm;

pub use option::Unprepared;
pub use registration::{Registered, RegistrationError, DOCUMENT};
pub use text::{CardText, QueryRule, Unpaired, Unproved};

use query::Read;

/// The Credential Format Identifier (`zkp_req`, Introduction).
const NAME: FormatName = siros_syntax::checked!(FormatName, "zkp_req");

/// The wallet's issuer trust store and each nym_auth credential's `secret_seed`, delivered
/// (nym_auth 0.7, "Issuance of the seeds").
///
/// # Implementing
///
/// The app implements it over its keystore. Phase 2 asks for the seed once to revalidate and once
/// to present: the Wallet opens the commitment again for each use (privatedata, Section 5A.2).
/// `testing::TestSecrets` is the double.
pub trait NymSecrets {
    /// The issuer trust store used to register credentials, refreshed before presentation.
    /// Without a store only the chain itself can supply authority values (`aki`).
    fn issuer_trust_store(&self) -> Option<&siros_trust::TrustStore> {
        None
    }

    /// The seed delivered with the credential.
    ///
    /// # Errors
    ///
    /// The store holds no seed for the credential, or broke its contract.
    fn secret_seed(&self, credential: &CredentialId<'_>) -> Result<SecretSeed, Fault>;
}

/// The modules the plug-in's phase 2 calls: the core's `Platform` for the proof time, and the
/// host's [`NymSecrets`].
pub trait NymHost: Has<dyn Platform> + Has<dyn NymSecrets> {}

impl<H> NymHost for H where H: Has<dyn Platform> + Has<dyn NymSecrets> {}

/// The `zkp_req` format plug-in. Its `verifier_id` takes the one form the Verifiers' trust
/// framework fixes (nym_auth rulebook, "Verifier identity").
#[derive(Debug, Clone)]
pub struct ZkpReq {
    id: FormatId<'static>,
    form: VerifierIdForm,
    planning_date: Option<Date>,
    systems: Vec<NymAuthSystem>,
}

impl ZkpReq {
    /// The plug-in, its `verifier_id` in the `x509_san_dns` form: the authenticated Client
    /// Identifier, as `main`'s presenter takes it.
    ///
    /// # Errors
    ///
    /// The identifier `zkp_req` is no Credential Format Identifier, which `checked!` refuses
    /// when the crate builds.
    pub fn new() -> Result<Self, InvalidId> {
        Ok(Self {
            id: FormatId::parse(NAME.as_str())?,
            form: VerifierIdForm::default(),
            planning_date: None,
            systems: NymAuthSystem::ALL
                .into_iter()
                .filter(|s| !s.experimental())
                .collect(),
        })
    }

    /// Only advertise and plan against systems this host can prove.
    #[must_use]
    pub fn with_systems(mut self, systems: &[NymAuthSystem]) -> Self {
        self.systems = NymAuthSystem::ALL
            .into_iter()
            .filter(|s| systems.contains(s))
            .collect();
        self
    }

    /// Match only options whose age bounds a system can encode on the date of `now`.
    /// Without a planning clock the plug-in defers these bounds to phase 2. In either
    /// case phase 2 rechecks them at the actual proof time.
    ///
    /// # Errors
    ///
    /// [`Fault`] if the clock is outside the proof calendar.
    pub fn at(self, now: Timestamp) -> Result<Self, Fault> {
        Ok(Self {
            planning_date: Some(option::proof_time(now)?.date()),
            ..self
        })
    }

    /// The plug-in with its `verifier_id` in the form `form`.
    #[must_use]
    pub fn fixing(self, form: VerifierIdForm) -> Self {
        Self { form, ..self }
    }
}

/// The plug-in's fault error: the log line, and the error that caused the fault.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "plugin.fault")]
struct ZkpFault {
    #[explain(skip)]
    detail: Detail,
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The plug-in's fault, its log line written by `detail`.
fn fault(detail: Detail) -> Fault {
    Fault::new(ZkpFault {
        detail,
        cause: None,
    })
}

/// The plug-in's fault caused by an error, its log line written by `detail`.
fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(ZkpFault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

/// A string of the core's JSON.
fn json_text(value: &str) -> Node<'static> {
    Node::String(Cow::Owned(value.to_owned()))
}

impl Format for ZkpReq {
    fn id(&self) -> FormatId<'_> {
        self.id.borrowed()
    }

    /// None: a `ZkpPresentation` carries no response member (`zkp_req`, Section 4).
    fn reserved(&self) -> &[Member] {
        &[]
    }

    fn query<'q>(
        &'q self,
        query: &'q Query<'q>,
        context: QueryContext<'q>,
    ) -> Result<Box<dyn FormatQuery + 'q>, AllOf<Refusal>> {
        Ok(
            match Read::of(query, &context, self.planning_date, &self.systems)? {
                Read::NymAuth(read) => read,
                Read::OtherType(other) => Box::new(other),
            },
        )
    }

    /// The proof backends and the systems of this crate, each once in its order (`zkp_req`,
    /// Section 1.2): `proof_backend_values` and `system_id_values`.
    fn wallet_formats(&self) -> Result<Node<'static>, Fault> {
        let mut backends: Vec<Node<'static>> = Vec::new();
        for backend in self.systems.iter().flat_map(|system| system.backends()) {
            let backend = json_text(backend.as_str());
            if !backends.contains(&backend) {
                backends.push(backend);
            }
        }
        let systems = self
            .systems
            .iter()
            .map(|system| json_text(system.id().as_str()))
            .collect();
        Ok(Node::Object(known_object! {
            "proof_backend_values" => Some(Node::Array(backends)),
            "system_id_values" => Some(Node::Array(systems)),
        }))
    }

    /// None: a `ZkpPresentation` carries no profile's member.
    fn placement(&self) -> Option<Placement> {
        None
    }

    /// The credential's `docType`, which its view holds ([`Registered::view`]).
    fn additions<'c>(
        &self,
        credential: &'c Credential<'c>,
    ) -> Result<Box<dyn ViewAdditions + 'c>, Fault> {
        let id = || credential.id.to_string();
        let view = std::str::from_utf8(credential.view)
            .map_err(|e| caused(detail!("{id}: the view is no text", id = id()), e))?;
        let view = Node::parse(view).map_err(|e| caused(detail!("{id}: view", id = id()), e))?;
        let doctype = view
            .get("type")
            .and_then(Node::as_str)
            .ok_or_else(|| fault(detail!("{id}: a view without a docType", id = id())))?;
        let doctype = CredentialType::parse(doctype)
            .map_err(|e| caused(detail!("{id}: the view's docType", id = id()), e))?;
        Ok(Box::new(ViewTypes::new(vec![doctype.into_owned()])))
    }
}

/// Phase 2 over a host of the plug-in's modules.
impl<H: NymHost> FormatHost<H> for ZkpReq {
    /// The query read with phase 1's rules, then nym_auth's `verifier_id` of the authenticated
    /// Verifier in the plug-in's form. A `verifier_id` that comes from no authenticated source
    /// refuses the query (nym_auth rulebook, "Verifier identity").
    fn answer<'q>(
        &'q self,
        query: &'q Query<'q>,
        context: AnsweredContext<'q>,
    ) -> Result<Box<dyn AnsweredQuery<H> + 'q>, AllOf<Refusal>> {
        Ok(
            match Read::of(query, context.context(), self.planning_date, &self.systems)? {
                Read::NymAuth(read) => Box::new((*read).answering(&context, self.form)?),
                Read::OtherType(other) => Box::new(other),
            },
        )
    }
}

/// The card's statements that no request names: its title and the `pseudonym` row's. An
/// `age_check` row's value reads the request's bounds.
impl Statements for ZkpReq {
    fn statements(
        &self,
        _credential: &Credential<'_>,
        _env: &Env,
        _schemas: siros_i18n::Schemas<'_>,
    ) -> Result<Vec<Box<dyn siros_i18n::Message>>, Fault> {
        Ok(CardText::FIXED
            .into_iter()
            .map(|text| Box::new(text) as Box<dyn siros_i18n::Message>)
            .collect())
    }
}
