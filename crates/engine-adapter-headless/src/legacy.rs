// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! `main`'s rules on the legacy port beyond the core's: the claims path a selection names, the
//! DCQL query's form, the reading of a `transaction_data` entry (T1) and the Key Binding JWT
//! claims its binding writes (T7). The presenter validates each entry itself (wmp-openid4x §3.2.5
//! requirement 2), and the core runs its own rules only over a request it parsed.

use std::borrow::Cow;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use siros_openid4vp::claims::{ClaimPath, Claims, Step};
use siros_openid4vp::hash::{HashAlgorithm as _, Sha2};
use siros_openid4vp::ids::QueryId;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::request::{Entry as Decoded, HolderBinding, Malformed, Query};
use siros_ts12::AmrMethod;

/// The algorithms the wallet computes for `transaction_data_hashes` (OpenID4VP 1.0 B.3.3.1).
const COMPUTED: [Sha2; 3] = [Sha2::Sha256, Sha2::Sha384, Sha2::Sha512];
/// EC TS12 v1.0.1 §4.3's types, whose Key Binding JWT holds `jti`, `response_mode` and `amr`.
const TS12_TYPES: [&str; 4] = [
    "urn:eudi:sca:payment:1",
    "urn:eudi:sca:login_risk_transaction:1",
    "urn:eudi:sca:account_access:1",
    "urn:eudi:sca:emandate:1",
];
/// The `response_mode` values a TS12 Key Binding JWT names (OpenID4VP 1.0 §8, Annex A).
const RESPONSE_MODES: [&str; 5] = [
    "direct_post",
    "direct_post.jwt",
    "direct_post.cwt",
    "dc_api",
    "dc_api.jwt",
];
/// An entry's members: OpenID4VP 1.0 §5.1 and B.3.3.1; PaSO Proof Metadata §5.1's `metadata`.
const MEMBERS: [&str; 5] = ["type", "credential_ids", "payload", "metadata", ALG];
const ALG: &str = "transaction_data_hashes_alg";

/// Why an entry or the query it names is refused; the reason goes to the operator's log.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Refusal {
    #[error(transparent)]
    Malformed(#[from] Malformed),
    #[error("not canonical base64url: a trailing bit is set (RFC 4648 §3.5)")]
    NotCanonical,
    #[error("a number has no finite binary64, i64 or u64 value")]
    Number,
    #[error("{0} is absent, has the wrong type or is empty")]
    Member(&'static str),
    #[error("credential_ids names {0}: no query, or one waiving holder binding (B.3)")]
    CredentialId(String),
    #[error("transaction_data_hashes_alg names no algorithm the wallet computes")]
    Unsupported,
    #[error("the member {0} is unknown")]
    Unknown(String),
}

/// An entry read under `main`'s rules: the string as received, whether TS12 governs it, the
/// queries it names, and the algorithm its hash takes when the entry lists one.
pub(crate) struct Entry<'a> {
    raw: &'a str,
    ts12: bool,
    credential_ids: Vec<QueryId<'static>>,
    listed: Option<Sha2>,
}

/// What a TS12 rulebook binds beside the hash (EC TS12 v1.0.1 §3.6).
pub(crate) struct Ts12Claims<'a> {
    pub(crate) jti: [u8; 16],
    pub(crate) response_mode: &'static str,
    pub(crate) amr: &'a [AmrMethod],
}

/// The claims path `text` names: a JSON array of strings, `null` and integers in `u64`
/// (OpenID4VP 1.0 §7.1), as `main` reads it.
///
/// # Errors
///
/// Why `text` names no claims path.
pub(crate) fn claim_path(text: &str) -> Result<ClaimPath<'_>, String> {
    let refused = |why: &str| format!("the selection {text} {why} (OpenID4VP 1.0 §7.1)");
    let node = Node::parse(text).map_err(|e| refused(&format!("is no JSON: {e}")))?;
    let negative = node
        .as_array()
        .ok_or_else(|| refused("is no JSON array"))?
        .iter()
        .any(|step| match step {
            Node::Number(number) => number.text().starts_with('-'),
            _ => false,
        });
    let path = ClaimPath::parse(&node).ok_or_else(|| refused("is no claims path"))?;
    let beyond = path
        .steps()
        .iter()
        .any(|step| matches!(step, Step::Beyond(_)));
    if negative || beyond {
        return Err(refused("holds an index outside u64"));
    }
    Ok(path)
}

/// Refuses a DCQL query that breaks OpenID4VP 1.0 §6's form: §6.1 and §6.2 as the core reads
/// them, each query's `meta` object (§6.1), its `claims` and `claim_sets` (§6.3, §6.4), and an
/// `mso_mdoc` path of two strings (§7.2.1).
pub(crate) fn query_form(queries: &[Query<'_>]) -> Result<(), String> {
    for query in queries {
        let id = query.id();
        if query
            .object()
            .get("meta")
            .and_then(Node::as_object)
            .is_none()
        {
            return Err(format!("the query {id} holds no meta object"));
        }
        let claims = Claims::parse(query.object()).map_err(|e| format!("the query {id}: {e}"))?;
        let mdoc_path = |path: &ClaimPath<'_>| matches!(path.steps(), [Step::Key(_), Step::Key(_)]);
        if query.format().as_str() == "mso_mdoc"
            && !claims.claims().iter().all(|claim| mdoc_path(claim.path()))
        {
            return Err(format!(
                "the mso_mdoc query {id} names a path of other than two names"
            ));
        }
    }
    Ok(())
}

/// The `response_mode` named `name`, among those a TS12 Key Binding JWT names.
pub(crate) fn response_mode(name: &str) -> Option<&'static str> {
    RESPONSE_MODES.into_iter().find(|mode| *mode == name)
}

impl<'a> Entry<'a> {
    /// The entry `raw` of a request whose DCQL query holds `queries`.
    pub(crate) fn read(raw: &'a str, queries: &[Query<'_>]) -> Result<Self, Refusal> {
        let decoded = Decoded::decode(Cow::Borrowed(raw))?;
        if URL_SAFE_NO_PAD.encode(decoded.decoded()) != raw {
            return Err(Refusal::NotCanonical);
        }
        let members = decoded.members();
        if !members.members().iter().all(|m| representable(&m.value)) {
            return Err(Refusal::Number);
        }
        if decoded.kind().as_str().is_empty() {
            return Err(Refusal::Member("type"));
        }
        let credential_ids = decoded
            .credential_ids()
            .iter()
            .map(|named| {
                queries
                    .iter()
                    .find(|query| query.id().as_str() == named.as_str())
                    .filter(|query| {
                        query.format().as_str() != "dc+sd-jwt"
                            || query.holder_binding() == HolderBinding::Required
                    })
                    .map(|query| query.id().clone().into_owned())
                    .ok_or_else(|| Refusal::CredentialId(named.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if members.get("payload").and_then(Node::as_object).is_none() {
            return Err(Refusal::Member("payload"));
        }
        if members
            .get("metadata")
            .is_some_and(|m| m.as_str().is_none())
        {
            return Err(Refusal::Member("metadata"));
        }
        let listed = listed(members)?;
        if let Some(unknown) = members.names().find(|name| !MEMBERS.contains(name)) {
            return Err(Refusal::Unknown(unknown.to_owned()));
        }
        let ts12 = TS12_TYPES.contains(&decoded.kind().as_str());
        Ok(Self {
            raw,
            ts12,
            credential_ids,
            listed,
        })
    }

    /// Whether `credential_ids` names the query `id`.
    pub(crate) fn names(&self, id: &QueryId<'_>) -> bool {
        self.credential_ids.iter().any(|named| named == id)
    }

    /// The claims the entry adds to the Key Binding JWT, in their order: `transaction_data_hashes`,
    /// the hash of the entry as received; `transaction_data_hashes_alg` when the entry lists
    /// algorithms (B.3.3.1); under TS12, `jti`, `response_mode` and `amr` (EC TS12 v1.0.1 §3.6),
    /// which only TS12 asks `ts12` for.
    pub(crate) fn claims<'t>(
        &self,
        ts12: impl FnOnce() -> Result<Ts12Claims<'t>, String>,
    ) -> Result<Vec<(Cow<'static, str>, Node<'static>)>, String> {
        let text = |value: &str| Node::String(Cow::Owned(value.to_owned()));
        let alg = self.listed.unwrap_or(Sha2::Sha256);
        let hash = URL_SAFE_NO_PAD.encode(alg.digest(self.raw.as_bytes()));
        let mut claims = vec![(
            "transaction_data_hashes".into(),
            Node::Array(vec![text(&hash)]),
        )];
        if self.listed.is_some() {
            claims.push((ALG.into(), text(alg.name().as_str())));
        }
        if self.ts12 {
            let bound = ts12()?;
            let amr = bound.amr.iter().map(|method| {
                let category = Cow::Borrowed(method.category().name());
                Node::Object(Object::single(category, text(method.name())))
            });
            claims.push(("jti".into(), text(&URL_SAFE_NO_PAD.encode(bound.jti))));
            claims.push(("response_mode".into(), text(bound.response_mode)));
            claims.push(("amr".into(), Node::Array(amr.collect())));
        }
        Ok(claims)
    }
}

/// The first algorithm of `transaction_data_hashes_alg` the wallet computes, `None` without the
/// member: a non-empty array of Hash Name Strings (B.3.3.1), or one string as CS-12 §8.1 sends it.
fn listed(members: &Object<'_>) -> Result<Option<Sha2>, Refusal> {
    let names: Vec<&str> = match members.get(ALG) {
        None => return Ok(None),
        Some(Node::String(name)) => vec![name],
        Some(Node::Array(items)) if !items.is_empty() => items
            .iter()
            .map(|item| item.as_str().ok_or(Refusal::Member(ALG)))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(Refusal::Member(ALG)),
    };
    let computed = |name: &str| COMPUTED.into_iter().find(|alg| alg.name().as_str() == name);
    names
        .into_iter()
        .find_map(computed)
        .map(Some)
        .ok_or(Refusal::Unsupported)
}

/// Whether every number of `node` has a finite binary64 value, an integer an `i64` or `u64` one.
fn representable(node: &Node<'_>) -> bool {
    match node {
        Node::Number(number) if number.text().contains(['.', 'e', 'E']) => {
            number.text().parse::<f64>().is_ok_and(f64::is_finite)
        }
        Node::Number(number) => {
            number.text().parse::<i64>().is_ok() || number.text().parse::<u64>().is_ok()
        }
        Node::Array(items) => items.iter().all(representable),
        Node::Object(object) => object.members().iter().all(|m| representable(&m.value)),
        Node::Null | Node::Bool(_) | Node::String(_) => true,
    }
}
