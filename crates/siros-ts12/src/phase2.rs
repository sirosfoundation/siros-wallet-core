//! The wallet's profile: siros-paso's profile of [`SCHEME`] with its phase 2, the https images the
//! matcher had not fetched, and TS12's authentication need and Key Binding JWT claims (TS12 §3.6).

use std::borrow::Cow;

use siros_i18n::Context;
use siros_openid4vp::detail;
use siros_openid4vp::hash;
use siros_openid4vp::host::{Authentication, AuthenticationNeed, Has, ProfileHost};
use siros_openid4vp::ids::InvalidId;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::{
    Answered, Binding, Bound, Build, Detail, Fault, FetchedRecord, HostedProfile, JsonText, Member,
    MemberValue, Members, NoCandidate, Profile, ProfileHandle, RegistryBuilder, ViewAdditions,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{Entry, EntryIndex, Request};
use siros_openid4vp::rows::{Env, HttpsUrl};
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::Placement;
use siros_paso::render::ItemBound;
use siros_paso::{Fetch, PasoFinding, PasoProfile, RandomIds};

use crate::{SCHEME, amr};

/// The profile's fault: a module that broke its contract.
#[derive(Debug, thiserror::Error, siros_explain::Explain)]
#[error("{detail}")]
#[explain(id = "fault")]
struct Ts12Fault {
    /// What failed, for the log.
    #[explain(skip)]
    detail: Detail,
    /// The error that caused it.
    #[source]
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
}

/// The profile's fault, its log line written by `detail`.
fn fault(detail: Detail) -> Fault {
    Fault::new(Ts12Fault {
        detail,
        cause: None,
    })
}

/// The profile's fault caused by an error, its log line written by `detail`.
fn caused(detail: Detail, cause: impl std::error::Error + Send + Sync + 'static) -> Fault {
    Fault::new(Ts12Fault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

/// The record's one entry.
fn the_entry<'r>(record: &Answered<'r>) -> Result<&'r Entry<'r>, Fault> {
    let [index] = record.entries().entries() else {
        return Err(fault(detail!("bound entries other than one")));
    };
    record
        .request()
        .entry(*index)
        .ok_or_else(|| fault(detail!("a bound entry the request lacks")))
}

/// The wallet's TS12 profile: siros-paso's [`PasoProfile::scheme`] of [`SCHEME`], whose phase 2
/// writes TS12's Key Binding JWT claims.
#[derive(Debug, Clone)]
pub struct Ts12Profile(PasoProfile);

impl Default for Ts12Profile {
    /// No resource fetched, the bound 200.
    fn default() -> Self {
        Self(PasoProfile::scheme(SCHEME))
    }
}

impl Ts12Profile {
    /// The profile with what the wallet knows of a resource; the first said of a URL holds.
    #[must_use]
    pub fn with_resource(self, url: HttpsUrl, fetch: Fetch) -> Self {
        Self(self.0.with_resource(url, fetch))
    }

    /// The profile with another item bound.
    #[must_use]
    pub fn with_bound(self, bound: ItemBound) -> Self {
        Self(self.0.with_bound(bound))
    }

    /// Registers the profile under `urn:eudi:sca:`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`]: the scheme's prefix is none.
    pub fn register<H>(self, builder: &mut RegistryBuilder<H>) -> Result<ProfileHandle, InvalidId>
    where
        H: Build,
        Self: HostedProfile<H>,
    {
        let prefix = siros_openid4vp::ids::TypePrefix::parse(SCHEME.prefix)?;
        let handle = builder.profile(self);
        builder.prefix(prefix, handle);
        Ok(handle)
    }
}

impl Profile for Ts12Profile {
    type Finding = PasoFinding;

    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        self.0.refusals(request, entries)
    }

    fn members(&self, placement: Placement) -> Option<&[Member]> {
        self.0.members(placement)
    }

    fn bind(
        &self,
        binding: Binding<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Bound, NoCandidate> {
        self.0.bind(binding, env, context)
    }

    fn reserves(
        &self,
        credential: &Credential<'_>,
        additions: &dyn ViewAdditions,
    ) -> Result<bool, Fault> {
        self.0.reserves(credential, additions)
    }
}

/// Needs the modules of siros-paso's profile, and `RandomIds` for `jti`.
impl<H> ProfileHost<H> for Ts12Profile
where
    H: Has<dyn RandomIds>,
    PasoProfile: ProfileHost<H>,
{
    /// View §3: the https images the payload displays that the matcher had not fetched.
    fn wanted(&self, record: Answered<'_>, host: &H) -> Result<Vec<HttpsUrl>, Fault> {
        ProfileHost::<H>::wanted(&self.0, record, host)
    }

    /// The profile knowing the failed images as failed fetches: first match then moves past the
    /// entries they rendered.
    fn informed(&self, findings: &[&PasoFinding]) -> Self {
        Self(ProfileHost::<H>::informed(&self.0, findings))
    }

    /// `amr` always holds two categories.
    fn authentication(&self, _record: Answered<'_>) -> Result<AuthenticationNeed, Fault> {
        Ok(AuthenticationNeed::Strong)
    }

    /// View §3: each image the caller fetched meets its integrity value and is an image.
    fn revalidate(
        &self,
        record: FetchedRecord<'_>,
        host: &H,
    ) -> Result<Option<PasoFinding>, Fault> {
        ProfileHost::<H>::revalidate(&self.0, record, host)
    }

    /// The Key Binding JWT's TS12 claims (TS12 §3.6, CS-12 §7.3 item 8, §8.2).
    fn respond(
        &self,
        record: Answered<'_>,
        host: &H,
        authentication: &Authentication,
    ) -> Result<Members, Fault> {
        let mut members = vec![
            (
                Member::claim("jti"),
                MemberValue::Text(Has::<dyn RandomIds>::module(host).random_id().to_string()),
            ),
            (
                Member::claim("response_mode"),
                MemberValue::Text(record.mode().as_str().to_owned()),
            ),
            (
                Member::claim("amr"),
                MemberValue::Json(JsonText::from(&amr_claim(authentication))),
            ),
        ];
        let hashes = hash::members(&[the_entry(&record)?], record.request().envelope().hashes())
            .map_err(|e| caused(detail!("B.3.3.1 hashes"), e))?;
        members.extend(hashes.iter().cloned());
        Members::new(members).map_err(|e| caused(detail!("TS12's claims"), e))
    }
}

/// One object per factor applied, in the order applied.
fn amr_claim(authentication: &Authentication) -> Node<'static> {
    Node::Array(
        authentication
            .factors()
            .items()
            .iter()
            .map(|factor| {
                let method = amr(factor);
                Node::Object(Object::single(
                    Cow::Borrowed(method.category().name()),
                    Node::String(Cow::Borrowed(method.name())),
                ))
            })
            .collect(),
    )
}
