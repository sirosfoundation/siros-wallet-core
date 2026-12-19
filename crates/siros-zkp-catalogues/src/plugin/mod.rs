//! Wallet integration for the `zkp_req` protocol (Sections 1 to 6).
//!
//! Register catalogue plug-ins on [`ZkpReq`]. Both phases dispatch the protocol's
//! parsed query to exactly one catalogue. Unsupported credential types match
//! nothing. A refusal never retries through a different catalogue.
//!
//! [`NymAuth`] is the default. It registers mdoc proof views, checks request
//! policy and prepares the device signature, prover job and presentation.
//! Signing and proving remain host effects (design decision D2).
//! The host can link the prover locally or use [`crate::wire`] across a worker.
mod nym_auth;
mod option;
mod query;
mod registration;
mod text;

use crate::capability::Capability;
pub use nym_auth::NymAuth;
use siros_mdoc::stored::StoredMdoc;
use siros_zkp_req::{read_request, SystemId, ZkpFormats, ZkpReqQuery};
use std::borrow::Cow;
use std::error::Error;
use std::sync::Arc;

use siros_explain::Explain;
use siros_openid4vp::detail;
use siros_openid4vp::host::{AnsweredContext, AnsweredQuery, FormatHost, Has, Platform, Timestamp};
use siros_openid4vp::ids::{CredentialId, CredentialType, FormatId, FormatName, InvalidId};
use siros_openid4vp::json::Node;
use siros_openid4vp::known_object;
use siros_openid4vp::plugins::{
    Detail, Fault, Format, FormatQuery, Member, Options, Statements, ViewAdditions, ViewTypes,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::Query;
use siros_openid4vp::routing::QueryContext;
use siros_openid4vp::rows::Env;
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::Placement;
use siros_syntax::AllOf;

pub use crate::attestation::SecretSeed;
use crate::date::Date;
use crate::verifier_id::VerifierIdForm;

pub use option::Unprepared;
pub use registration::{Registered, RegistrationError, DOCUMENT};
pub use text::{CardText, QueryRule, Unpaired, Unproved};

use query::{refused, OtherQuery};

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
pub trait ProofSecrets {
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
/// host's [`ProofSecrets`].
pub trait ProofHost: Has<dyn Platform> + Has<dyn ProofSecrets> {}

impl<H> ProofHost for H where H: Has<dyn Platform> + Has<dyn ProofSecrets> {}

/// Compatibility names for hosts implementing the original seed provider.
pub use ProofHost as NymHost;
/// Compatibility name for the original seed provider.
pub use ProofSecrets as NymSecrets;

/// Inputs read once by the protocol and shared by catalogue implementations.
pub struct ParsedQuery<'q> {
    /// The original Credential Query (for trust and source-format rules).
    pub query: &'q Query<'q>,
    /// Its typed `_req`, `_req_sets` and credential constraints.
    pub parsed: ZkpReqQuery,
    /// The verifier's advertised systems and backends.
    pub formats: ZkpFormats,
    /// The protocol's item positions in the wallet core.
    pub options: Options,
    /// The optional planning date. Revalidate at the actual proof time.
    pub planning_date: Option<Date>,
    /// The verifier identity policy configured by the wallet.
    pub verifier_id_form: VerifierIdForm,
}

/// A rulebook and its installed systems. A catalogue only requires the host
/// modules it actually uses. The same catalogue handles matching and presentation.
pub trait WalletCatalogue<H>: Send + Sync {
    /// The systems this installation supports (zkp_req §1.2).
    fn capabilities(&self) -> Vec<Capability>;

    /// Ownership by credential type and requested functions, before validation.
    /// Malformed parameters belong to the owning catalogue for refusal.
    fn claims(&self, query: &ZkpReqQuery) -> bool;

    /// Read the catalogue and its request policy for matching.
    ///
    /// # Errors
    /// The request breaks a catalogue rule.
    fn query<'q>(
        &'q self,
        input: ParsedQuery<'q>,
        context: QueryContext<'q>,
    ) -> Result<Box<dyn FormatQuery + 'q>, AllOf<Refusal>>;

    /// Reapply the same rules using the authenticated verifier.
    ///
    /// # Errors
    /// The request breaks a catalogue rule or verifier policy.
    fn answer<'q>(
        &'q self,
        input: ParsedQuery<'q>,
        context: AnsweredContext<'q>,
    ) -> Result<Box<dyn AnsweredQuery<H> + 'q>, AllOf<Refusal>>;

    /// Whether this catalogue needs an issuer-provisioned seed after consent.
    fn needs_seed(&self) -> bool {
        false
    }

    /// The proof view of an mdoc recognized by this catalogue.
    fn register_mdoc(&self, _mdoc: &StoredMdoc) -> Option<Registered> {
        None
    }

    /// Card labels resolved before any request.
    fn statements(&self) -> Vec<Box<dyn siros_i18n::Message>> {
        Vec::new()
    }
}

/// Why a catalogue cannot be registered.
#[derive(Debug, thiserror::Error)]
pub enum CatalogueError {
    /// The format identifier is invalid.
    #[error(transparent)]
    Id(#[from] InvalidId),
    /// A catalogue must provide a system, and each system an identifier and backend.
    #[error("a proof catalogue has no usable system or backend")]
    Empty,
    /// The built-in catalogues do not implement this system.
    #[error("unknown proof system {}", .0.as_str())]
    Unknown(SystemId),
    /// Two registrations name the same system.
    #[error("duplicate proof system {}", .0.as_str())]
    Duplicate(SystemId),
}

/// One wallet format for a nonempty collection of installed catalogues.
pub struct ZkpReq<H> {
    id: FormatId<'static>,
    form: VerifierIdForm,
    planning_date: Option<Date>,
    catalogues: Vec<Arc<dyn WalletCatalogue<H>>>,
    capabilities: Vec<Capability>,
}

impl<H> Clone for ZkpReq<H> {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            form: self.form,
            planning_date: self.planning_date,
            catalogues: self.catalogues.clone(),
            capabilities: self.capabilities.clone(),
        }
    }
}

impl<H: ProofHost> ZkpReq<H> {
    /// The published wallet profile. Experimental systems require explicit opt-in.
    ///
    /// # Errors
    /// The format identifier fails to parse.
    pub fn new() -> Result<Self, InvalidId> {
        let default = NymAuth::default();
        Ok(Self {
            id: format_id()?,
            form: VerifierIdForm::X509SanDns,
            planning_date: None,
            capabilities: <NymAuth as WalletCatalogue<H>>::capabilities(&default),
            catalogues: vec![Arc::new(default)],
        })
    }
}

/// The format identifier without constructing any catalogue.
///
/// # Errors
/// The format identifier fails to parse.
pub fn format_id() -> Result<FormatId<'static>, InvalidId> {
    FormatId::parse(NAME.as_str())
}

impl<H> ZkpReq<H> {
    /// A wallet with exactly one configured catalogue.
    ///
    /// # Errors
    /// See [`Self::register`].
    pub fn from_catalogue(
        catalogue: impl WalletCatalogue<H> + 'static,
    ) -> Result<Self, CatalogueError> {
        let mut result = Self {
            id: format_id()?,
            form: VerifierIdForm::X509SanDns,
            planning_date: None,
            capabilities: Vec::new(),
            catalogues: Vec::new(),
        };
        result.register(catalogue)?;
        Ok(result)
    }

    /// Register another catalogue. The operation is atomic.
    ///
    /// # Errors
    /// Reject empty or duplicate system registrations, including within a single plug-in.
    pub fn register(
        &mut self,
        catalogue: impl WalletCatalogue<H> + 'static,
    ) -> Result<(), CatalogueError> {
        let capabilities = catalogue.capabilities();
        if capabilities.is_empty() {
            return Err(CatalogueError::Empty);
        }
        let mut registered = self.capabilities.clone();
        for capability in capabilities {
            if capability.system.as_str().is_empty()
                || capability.backends.is_empty()
                || capability.backends.iter().any(|b| b.as_str().is_empty())
            {
                return Err(CatalogueError::Empty);
            }
            if registered
                .iter()
                .any(|other| other.system == capability.system)
            {
                return Err(CatalogueError::Duplicate(capability.system));
            }
            registered.push(capability);
        }
        self.capabilities = registered;
        self.catalogues.push(Arc::new(catalogue));
        Ok(())
    }

    /// The systems available for both matching and presentation.
    #[must_use]
    pub fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    /// Register a proof view using the same installed catalogues as presentation.
    ///
    /// # Errors
    /// More than one catalogue claims this credential under the same format.
    pub fn register_mdoc(
        &self,
        mdoc: &StoredMdoc,
    ) -> Result<Option<Registered>, RegistrationError> {
        let mut registrations = self.catalogues.iter().filter_map(|c| c.register_mdoc(mdoc));
        let first = registrations.next();
        if registrations.next().is_some() {
            return Err(RegistrationError::Ambiguous);
        }
        Ok(first)
    }

    fn owner(&self, query: &ZkpReqQuery) -> Result<Option<&dyn WalletCatalogue<H>>, QueryRule> {
        let mut owners = self.catalogues.iter().filter(|c| c.claims(query));
        let first = owners.next();
        if owners.next().is_some() {
            return Err(QueryRule::Ambiguous);
        }
        Ok(first.map(Arc::as_ref))
    }

    /// The selected catalogue's seed requirement. Ask only after consent.
    ///
    /// # Errors
    /// A malformed or ambiguous query cannot authorize a seed request.
    pub fn needs_seed(&self, query: &Query<'_>) -> Result<bool, QueryRule> {
        let parsed = ZkpReqQuery::parse(query).map_err(QueryRule::ZkpReq)?;
        Ok(self
            .owner(&parsed)?
            .is_some_and(WalletCatalogue::needs_seed))
    }

    fn read<'q>(
        &self,
        query: &'q Query<'q>,
        context: &QueryContext<'q>,
    ) -> Result<ParsedQuery<'q>, AllOf<Refusal>> {
        let (parsed, formats) = read_request(query, context.supported())
            .map_err(|rule| refused(QueryRule::ZkpReq(rule)))?;
        let options = query::options(&parsed).ok_or_else(|| refused(QueryRule::Items))?;
        Ok(ParsedQuery {
            query,
            parsed,
            formats,
            options,
            planning_date: self.planning_date,
            verifier_id_form: self.form,
        })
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

impl<H: 'static> Format for ZkpReq<H> {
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
        let input = self.read(query, &context)?;
        match self.owner(&input.parsed).map_err(refused)? {
            Some(catalogue) => catalogue.query(input, context),
            None => Ok(Box::new(OtherQuery {
                options: input.options,
            })),
        }
    }

    /// The proof backends and the systems of this crate, each once in its order (`zkp_req`,
    /// Section 1.2): `proof_backend_values` and `system_id_values`.
    fn wallet_formats(&self) -> Result<Node<'static>, Fault> {
        let mut backends: Vec<Node<'static>> = Vec::new();
        for backend in self
            .capabilities
            .iter()
            .flat_map(|capability| capability.backends)
        {
            let backend = json_text(backend.as_str());
            if !backends.contains(&backend) {
                backends.push(backend);
            }
        }
        let systems = self
            .capabilities
            .iter()
            .map(|capability| json_text(capability.system.as_str()))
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

impl<H: 'static> FormatHost<H> for ZkpReq<H> {
    fn answer<'q>(
        &'q self,
        query: &'q Query<'q>,
        context: AnsweredContext<'q>,
    ) -> Result<Box<dyn AnsweredQuery<H> + 'q>, AllOf<Refusal>> {
        let input = self.read(query, context.context())?;
        match self.owner(&input.parsed).map_err(refused)? {
            Some(catalogue) => catalogue.answer(input, context),
            None => Ok(Box::new(OtherQuery {
                options: input.options,
            })),
        }
    }
}

impl<H: 'static> Statements for ZkpReq<H> {
    fn statements(
        &self,
        _credential: &Credential<'_>,
        _env: &Env,
        _schemas: siros_i18n::Schemas<'_>,
    ) -> Result<Vec<Box<dyn siros_i18n::Message>>, Fault> {
        Ok(self
            .catalogues
            .iter()
            .flat_map(|c| c.statements())
            .collect())
    }
}
