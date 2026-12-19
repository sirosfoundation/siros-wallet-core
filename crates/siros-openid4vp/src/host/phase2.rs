//! The plug-ins' phase 2 over the build's host: each plug-in implements it under the bounds of
//! the modules it calls, and the registry takes the plug-in only when the build's host meets
//! them.

use siros_explain::Explain;
use siros_syntax::AllOf;

use super::{Authentication, AuthenticationNeed, Presentation, SignFailed, Signature, Usable};
use crate::ids::{CredentialId, FormatId};
use crate::plugins::{
    Answered, Fault, FetchedRecord, FindingData, Format, FormatQuery, Member, Members, OptionIndex,
    Profile,
};
use crate::refusal::Refusal;
use crate::request::Query;
use crate::routing::AnsweredContext;
use crate::rows::{Env, HttpsUrl};
use crate::session::Session;

/// A profile's phase 2 over the build's host; its bounds name the modules it calls.
pub trait ProfileHost<H>: Profile {
    /// The https resources the profile revalidates the record with, in the order it reads them;
    /// the caller fetches each distinct URL once. The record, the profile's own data and the
    /// host's modules decide them.
    fn wanted(&self, record: Answered<'_>, host: &H) -> Result<Vec<HttpsUrl>, Fault>;

    /// The profile with what phase 2 found, for re-running the consent: the matcher then treats
    /// those conditions as known to fail.
    #[must_use]
    fn informed(&self, findings: &[&Self::Finding]) -> Self;

    /// The End-User authentication the record needs (CS-12 §5 item 4; TS12 §3.6).
    ///
    /// # Errors
    ///
    /// The profile cannot read the record.
    fn authentication(&self, record: Answered<'_>) -> Result<AuthenticationNeed, Fault>;

    /// What the matcher assumed and phase 2 can check, checked now with the resources the
    /// profile wanted: the finding when something no longer holds.
    ///
    /// # Errors
    ///
    /// The profile's fault.
    fn revalidate(
        &self,
        record: FetchedRecord<'_>,
        host: &H,
    ) -> Result<Option<Self::Finding>, Fault>;

    /// The response members for the record's entries, from the request, the credential, what
    /// the record attests, the host's modules, and how the wallet authenticated the End-User.
    ///
    /// # Errors
    ///
    /// The profile's fault.
    fn respond(
        &self,
        record: Answered<'_>,
        host: &H,
        authentication: &Authentication,
    ) -> Result<Members, Fault>;
}

/// A format's phase 2 over the build's host: each query read again under the response mode the
/// request's rules accepted, with the Verifier the core authenticated. Only that reading has
/// phase-2 methods.
pub trait FormatHost<H>: Format {
    /// The query read for phase 2, with the rules phase 1 read it with and the format's rules that
    /// read the authenticated Verifier ([`AnsweredContext::verifier`]); refused with the format's
    /// request rules it breaks, as [`Format::query`] refuses it.
    ///
    /// # Errors
    ///
    /// The format's request rules the query breaks.
    fn answer<'q>(
        &'q self,
        query: &'q Query<'q>,
        context: AnsweredContext<'q>,
    ) -> Result<Box<dyn AnsweredQuery<H> + 'q>, AllOf<Refusal>>;
}

/// A query a format read for phase 2: phase 1's methods, and each answerable option as phase 2
/// reads it.
pub trait AnsweredQuery<H>: FormatQuery {
    /// The credential's answerable options, in the Verifier's order: the options
    /// [`FormatQuery::answerable`] gives, each with what phase 2 needs of it. `provided`: the
    /// response members the transaction bound to the credential writes.
    ///
    /// # Errors
    ///
    /// The format's fault.
    fn choose<'a>(
        &'a self,
        credential: Usable<'a>,
        env: &Env,
        provided: &[Member],
    ) -> Result<Vec<Box<dyn AnsweredOption<H> + 'a>>, Fault>;
}

/// An answerable option in phase 2: only its query's [`AnsweredQuery::choose`] makes one, so it
/// carries its own query, credential and option.
pub trait AnsweredOption<H> {
    /// The option.
    fn option(&self) -> OptionIndex;

    /// What phase 1 assumed of the credential and the option and could not check, checked now;
    /// the format's finding when it no longer holds.
    ///
    /// # Errors
    ///
    /// The format's fault.
    fn revalidate(
        &self,
        session: &Session<'_>,
        host: &H,
    ) -> Result<Option<Box<dyn FindingData>>, Fault>;

    /// The presentation of the option's items, its proof holding `members` beside the format's
    /// own; a proof that the credential's key signs waits on that signature ([`Unsigned`]), and a
    /// proof that the caller makes waits on the format's ask ([`Awaiting`]).
    ///
    /// # Errors
    ///
    /// The format's contract broken, or a step that failed with its reason.
    fn present(
        &self,
        members: &Members,
        session: &Session<'_>,
        host: &H,
    ) -> Result<Presented, PresentError>;
}

/// What a format's [`AnsweredOption::present`] writes: the presentation, or a presentation whose
/// proof waits on an effect the caller performs (design decision D2).
#[derive(Debug)]
pub enum Presented {
    /// The presentation.
    Ready(Presentation),
    /// The presentation once the credential's key signs.
    Unsigned(Unsigned),
    /// The presentation once the caller answers the format's own ask.
    Awaiting(Awaiting),
}

/// The JWS algorithm a signature takes (RFC 7518 §3.1), or a COSE algorithm's JOSE name (RFC 9053
/// §2.1): non-empty printable ASCII without space or `"`, and no `none` (RFC 8725 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SigningAlgorithm(String);

impl SigningAlgorithm {
    /// The algorithm named `name`; `None` for a name the rule refuses.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let printable = name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"');
        (!name.is_empty() && printable && name != "none").then(|| Self(name.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The public key a credential binds to its holder, as its format writes it: the key a
/// signature that [`SignAsk`] asks for verifies under.
#[derive(Debug, Clone, PartialEq)]
pub enum HolderKey {
    /// A JWK (RFC 7517): an SD-JWT VC's `cnf.jwk` (RFC 7800 §3.2).
    Jwk(crate::jose::VerificationKey),
    /// A `COSE_Key` (RFC 9052 §7), encoded: an mdoc's `deviceKey` (ISO/IEC 18013-5 §9.1.2.4).
    Cose(Vec<u8>),
}

/// A signature phase 2 asks its caller for (design decision D2): the format whose presentation
/// asks it, the input the credential's key signs under the algorithm its presentation names, and
/// the holder key the signature verifies under. The format defines the input's structure, so the
/// caller tells its keystore what the input is by the format's name. The caller signs with
/// whatever keystore holds the key, synchronously or later, and answers with the signature's
/// bytes. A caller whose keystore it does not trust checks the signature under [`SignAsk::key`]
/// before it answers.
#[derive(Debug, Clone, PartialEq)]
pub struct SignAsk {
    format: FormatId<'static>,
    credential: CredentialId<'static>,
    algorithm: SigningAlgorithm,
    input: Vec<u8>,
    key: HolderKey,
}

impl SignAsk {
    /// The ask of the format `format` for the signature over `input` by the credential's key,
    /// whose public half is `key`.
    #[must_use]
    pub fn new(
        format: &FormatId<'_>,
        credential: &CredentialId<'_>,
        algorithm: SigningAlgorithm,
        input: Vec<u8>,
        key: HolderKey,
    ) -> Self {
        Self {
            format: format.clone().into_owned(),
            credential: credential.clone().into_owned(),
            algorithm,
            input,
            key,
        }
    }

    /// The format that asks; the core checks that it is the format of the presentation's query.
    #[must_use]
    pub const fn format(&self) -> &FormatId<'static> {
        &self.format
    }

    /// The holder key the signature verifies under.
    #[must_use]
    pub const fn key(&self) -> &HolderKey {
        &self.key
    }

    /// The credential whose key signs.
    #[must_use]
    pub const fn credential(&self) -> &CredentialId<'static> {
        &self.credential
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &SigningAlgorithm {
        &self.algorithm
    }

    /// The bytes the key signs.
    #[must_use]
    pub fn input(&self) -> &[u8] {
        &self.input
    }
}

/// The step that writes a presentation, or its next effect, from its signature. It owns what it
/// writes, so the caller can hold it while it obtains the signature.
type Finish = Box<dyn FnOnce(Signature) -> Result<Presented, PresentError> + Send>;

/// A presentation whose proof waits on one signature: the ask, and the format's step that writes
/// the presentation from the signature. Only a format's [`AnsweredOption::present`] makes one.
pub struct Unsigned {
    ask: SignAsk,
    finish: Finish,
}

impl Unsigned {
    /// The presentation `finish` writes once the key signs `ask`.
    #[must_use]
    pub fn new(
        ask: SignAsk,
        finish: impl FnOnce(Signature) -> Result<Presentation, PresentError> + Send + 'static,
    ) -> Self {
        Self::then(ask, move |signature| {
            finish(signature).map(Presented::Ready)
        })
    }

    /// The presentation, or its next effect, that `finish` writes once the key signs `ask`.
    #[must_use]
    pub fn then(
        ask: SignAsk,
        finish: impl FnOnce(Signature) -> Result<Presented, PresentError> + Send + 'static,
    ) -> Self {
        Self {
            ask,
            finish: Box::new(finish),
        }
    }

    /// The signature the presentation waits on.
    #[must_use]
    pub const fn ask(&self) -> &SignAsk {
        &self.ask
    }

    /// The presentation, or its next effect, with the signature, written by the format's step.
    ///
    /// # Errors
    ///
    /// The format's contract broken, or a step that failed with its reason.
    pub fn finish(self, signature: Signature) -> Result<Presented, PresentError> {
        (self.finish)(signature)
    }
}

impl std::fmt::Debug for Unsigned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unsigned")
            .field("ask", &self.ask)
            .finish_non_exhaustive()
    }
}

/// An ask a format's presentation puts to its caller beside the signature (design decision D2):
/// the format's input, which the caller answers with the format's output. A zero-knowledge proof
/// that the host's prover makes is one. The format defines both byte forms, and the core reads
/// neither. The caller answers it synchronously or later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatAsk {
    format: FormatId<'static>,
    credential: CredentialId<'static>,
    input: Vec<u8>,
}

impl FormatAsk {
    /// The ask of the format `format` about the credential, with the format's `input`.
    #[must_use]
    pub fn new(format: &FormatId<'_>, credential: &CredentialId<'_>, input: Vec<u8>) -> Self {
        Self {
            format: format.clone().into_owned(),
            credential: credential.clone().into_owned(),
            input,
        }
    }

    /// The format that asks; the core checks that it is the format of the presentation's query.
    #[must_use]
    pub const fn format(&self) -> &FormatId<'static> {
        &self.format
    }

    /// The credential the presentation presents.
    #[must_use]
    pub const fn credential(&self) -> &CredentialId<'static> {
        &self.credential
    }

    /// The format's input.
    #[must_use]
    pub fn input(&self) -> &[u8] {
        &self.input
    }
}

/// The step that writes a presentation, or its next effect, from the format's output.
type Resume = Box<dyn FnOnce(Vec<u8>) -> Result<Presented, PresentError> + Send>;

/// A presentation whose proof waits on the format's own ask: the ask, and the format's step that
/// writes the presentation from the caller's answer. Only a format's step makes one.
pub struct Awaiting {
    ask: FormatAsk,
    resume: Resume,
}

impl Awaiting {
    /// The presentation, or its next effect, that `resume` writes from the answer to `ask`.
    #[must_use]
    pub fn new(
        ask: FormatAsk,
        resume: impl FnOnce(Vec<u8>) -> Result<Presented, PresentError> + Send + 'static,
    ) -> Self {
        Self {
            ask,
            resume: Box::new(resume),
        }
    }

    /// The ask the presentation waits on.
    #[must_use]
    pub const fn ask(&self) -> &FormatAsk {
        &self.ask
    }

    /// The presentation, or its next effect, from the caller's `output`, written by the format's
    /// step.
    ///
    /// # Errors
    ///
    /// The format's contract broken, or a step that failed with its reason.
    pub fn resume(self, output: Vec<u8>) -> Result<Presented, PresentError> {
        (self.resume)(output)
    }
}

impl std::fmt::Debug for Awaiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Awaiting")
            .field("ask", &self.ask)
            .finish_non_exhaustive()
    }
}

/// Why a format made no presentation: its contract broken, or a step that failed without a bug,
/// such as a cancelled key prompt or a prover's refusal.
#[derive(Debug, thiserror::Error, Explain)]
pub enum PresentError {
    /// The plug-in broke its contract.
    #[error(transparent)]
    Fault(#[from] Fault),
    /// A step failed: a cancelled key prompt.
    #[error("the presentation failed: {reason}")]
    #[explain(id = "present.failed")]
    Failed {
        /// The plug-in's own error.
        #[source]
        reason: Box<dyn Explain>,
    },
}

impl From<SignFailed> for PresentError {
    fn from(failed: SignFailed) -> Self {
        match failed {
            SignFailed::Fault(fault) => Self::Fault(fault),
            cancelled @ SignFailed::Cancelled => Self::Failed {
                reason: Box::new(cancelled),
            },
        }
    }
}
