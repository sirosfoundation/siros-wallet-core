//! Phase 2: the https logo a displayed `payee.logo` names, the authentication need and TS12's Key
//! Binding JWT claims (TS12 §3.6).

use std::borrow::Cow;

use siros_openid4vp::detail;
use siros_openid4vp::effects::Fetch;
use siros_openid4vp::hash;
use siros_openid4vp::host::{Authentication, AuthenticationNeed, Has, Platform, ProfileHost};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::{
    Answered, Fault, FetchedRecord, JsonText, Member, MemberValue, Members,
};
use siros_openid4vp::request::Entry;
use siros_openid4vp::rows::HttpsUrl;
use siros_paso::RandomIds;
use siros_paso::image::{self, Resolution};
use siros_paso::outcome::NotCompatible;
use siros_paso::value::{Kinds, SCHEMAS};
use siros_syntax::{ISO, Keyed, Schemas};

use crate::payload::{Integrity, Logo};
use crate::{
    Translated, Ts12Finding, Ts12Profile, amr, caused, fault, read_document, read_registered,
    translate,
};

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

/// The record's entry translated for its credential, which phase 1 bound, its values read by
/// siros-paso's [`SCHEMAS`] over `ISO`.
fn translated_of(record: &Answered<'_>) -> Result<Translated, Fault> {
    let node = read_document(record.credential())?
        .ok_or_else(|| fault(detail!("a bound credential without its document")))?;
    let document = read_registered(&node)?;
    let schemas = Schemas::new()
        .source(ISO)
        .and_then(|schemas| schemas.source(SCHEMAS))
        .map_err(|e| caused(detail!("the PaSO schemas"), e))?;
    let kinds = Kinds::of(siros_i18n::Schemas::from(&schemas))
        .map_err(|e| caused(detail!("the PaSO schemas"), e))?;
    translate(&document, the_entry(record)?, kinds)
        .map_err(|e| caused(detail!("the PaSO schemas"), e))?
        .map_err(|e| caused(detail!("a bound entry that no longer translates"), e))
}

/// The https logo the metadata displays: its URL and its integrity value.
fn displayed_https(translated: &Translated) -> Option<(&HttpsUrl, &Integrity)> {
    match translated.typed.logo() {
        Some(Logo::Https { url, integrity }) if translated.logo_displayed => Some((url, integrity)),
        _ => None,
    }
}

/// Needs the platform, and `RandomIds` for `jti`.
impl<H> ProfileHost<H> for Ts12Profile
where
    H: Has<dyn Platform> + Has<dyn RandomIds>,
{
    /// View §3: a displayed https logo the matcher had not fetched.
    fn wanted(&self, record: Answered<'_>, _host: &H) -> Result<Vec<HttpsUrl>, Fault> {
        let translated = translated_of(&record)?;
        Ok(displayed_https(&translated)
            .filter(|(url, _)| matches!(self.resolution(url.ascii()), Resolution::Unknown))
            .into_iter()
            .map(|(url, _)| url.clone())
            .collect())
    }

    /// The profile knowing the failed logo as a failed fetch: phase 1 then excludes the
    /// credential.
    fn informed(&self, findings: &[&Ts12Finding]) -> Self {
        let failed = findings.iter().map(|finding| {
            siros_syntax::Entry::new(
                finding.url.clone(),
                siros_paso::Fetch::Failed(finding.failure.to_string()),
            )
        });
        let mut informed = self.clone();
        informed.resources =
            Keyed::first_of(self.resources.entries().iter().cloned().chain(failed));
        informed
    }

    /// `amr` always holds two categories.
    fn authentication(&self, _record: Answered<'_>) -> Result<AuthenticationNeed, Fault> {
        Ok(AuthenticationNeed::Strong)
    }

    /// View §3: the logo the caller fetched meets its integrity value and is an image.
    fn revalidate(
        &self,
        record: FetchedRecord<'_>,
        _host: &H,
    ) -> Result<Option<Ts12Finding>, Fault> {
        let answered = record.record();
        let translated = translated_of(&answered)?;
        let Some((url, integrity)) = displayed_https(&translated) else {
            return Ok(None);
        };
        if !matches!(self.resolution(url.ascii()), Resolution::Unknown) {
            return Ok(None);
        }
        let fetch = record
            .resources()
            .fetched(url)
            .ok_or_else(|| fault(detail!("a logo the profile wanted is unanswered")))?;
        let resolution = |_: &str| match fetch {
            Fetch::Fetched { content, media } => Resolution::Fetched { content, media },
            Fetch::Unfetched => Resolution::Failed("the fetch failed"),
        };
        let written = Node::String(Cow::Borrowed(integrity.as_str()));
        match image::resolve(url.written(), Some(&written), &resolution) {
            Ok(_) => Ok(None),
            Err(NotCompatible::Image { failure, .. }) => Ok(Some(Ts12Finding {
                url: url.clone(),
                failure,
            })),
            Err(other) => Err(caused(detail!("a logo"), other)),
        }
    }

    /// The Key Binding JWT's TS12 claims (TS12 §3.6, CS-12 §7.3 item 8, §8.2).
    fn respond(
        &self,
        record: Answered<'_>,
        host: &H,
        authentication: &Authentication,
    ) -> Result<Members, Fault> {
        let amr = amr_claim(authentication);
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
                MemberValue::Json(JsonText::from(&amr)),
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
