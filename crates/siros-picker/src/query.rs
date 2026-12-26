// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Discovery only. The wallet verifies the original request and evaluates the full DCQL query.
//! Check available paths and proof options, never values. Public labels and transaction previews affect display.

use std::rc::Rc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rustc_hash::FxHashSet;
use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, SeqAccess, Visitor},
};
use serde_json::value::RawValue;

use crate::{Format, payment};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_QUERIES: usize = 64;
const MAX_PLANS: usize = 256;

pub(crate) struct Plan {
    pub request: usize,
    pub slots: Vec<Rc<Selector>>,
    pub wallet_only: bool,
}

pub(crate) struct Selector {
    /// Index in the original dcql_query.credentials array, even for reordered options.
    pub query: usize,
    pub format: Option<Format>,
    pub types: FxHashSet<String>,
    pub proof: Option<Vec<Function>>,
    pub payment: Option<payment::Payment>,
    pub paths: Vec<Vec<String>>,
    // Each option must run on one system. Never union capabilities across systems.
    pub proof_options: Option<Vec<Vec<usize>>>,
    pub formats: Option<Rc<serde_json::Value>>,
    pub ambiguous: bool,
}

pub(crate) enum Function {
    Pseudonym(Option<String>),
    Age(Option<String>),
}

// Legacy registrations may lack a circuit list. Only recognized functions
// and validated age ranges can be displayed on their rows.
fn preview(raw: &serde_json::Value) -> Option<Vec<Function>> {
    let list = raw.as_array()?;
    if list.is_empty() || list.len() > MAX_QUERIES {
        return None;
    }
    list.iter()
        .map(|item| match item.get("fn_id")?.as_str()? {
            "pseudonym" => Some(Function::Pseudonym(
                item.get("params")
                    .and_then(|p| p.get("prf"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
            )),
            "age_check" => {
                let range = match item.get("params").and_then(|p| p.get("range")) {
                    Some(range) => {
                        let text = range.as_str()?;
                        let _ = siros_zkp_catalogues::age::AgeRange::parse(text).ok()?;
                        Some(text.to_owned())
                    }
                    None => None,
                };
                Some(Function::Age(range))
            }
            _ => None,
        })
        .collect()
}

// Even a 1 MiB request can contain hundreds of thousands of tiny elements.
// Consume the tail without allocating it. Preserve clipping so a partial set can open the wallet.
struct Prefix<T, const LIMIT: usize> {
    items: Vec<T>,
    clipped: bool,
}

impl<'de, T: Deserialize<'de>, const LIMIT: usize> Deserialize<'de> for Prefix<T, LIMIT> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_seq(Self {
            items: Vec::new(),
            clipped: false,
        })
    }
}

impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for Prefix<T, LIMIT> {
    type Value = Self;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("array")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Self, A::Error> {
        while self.items.len() < LIMIT {
            let Some(item) = seq.next_element()? else {
                return Ok(self);
            };
            self.items.push(item);
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {
            self.clipped = true;
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(borrow)]
    requests: Prefix<&'a RawValue, MAX_PLANS>,
}

#[derive(Deserialize)]
struct Call<'a> {
    protocol: String,
    #[serde(borrow)]
    data: &'a RawValue,
}

#[derive(Deserialize)]
struct Wrapped {
    request: String,
}

#[derive(Deserialize)]
struct GeneralJws {
    payload: String,
    signatures: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct Payload {
    dcql_query: Query,
    client_metadata: Option<serde_json::Value>,
    transaction_data: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct Query {
    credentials: Prefix<Credential, MAX_QUERIES>,
    credential_sets: Option<Prefix<Set, MAX_QUERIES>>,
}

#[derive(Deserialize)]
struct Set {
    options: Prefix<Prefix<String, MAX_QUERIES>, MAX_PLANS>,
    required: Option<bool>,
}

#[derive(Deserialize)]
struct Credential {
    id: String,
    format: Option<String>,
    meta: Option<Meta>,
    #[serde(rename = "_req")]
    functions: Option<serde_json::Value>,
    #[serde(rename = "_req_sets")]
    function_sets: Option<Vec<Vec<usize>>>,
    claims: Option<Box<RawValue>>,
    claim_sets: Option<Prefix<Prefix<String, MAX_QUERIES>, MAX_QUERIES>>,
}

#[derive(Deserialize)]
struct Claim {
    id: Option<String>,
    path: Vec<serde_json::Value>,
}

#[derive(Default, Deserialize)]
struct Meta {
    #[serde(default, deserialize_with = "hint")]
    source_format: Option<String>,
    #[serde(default, deserialize_with = "hint")]
    doctype_value: Option<String>,
    #[serde(default, deserialize_with = "hint")]
    vct_values: Option<Prefix<String, MAX_PLANS>>,
}

// A field used by a different format must not discard the whole query.
// The wallet still validates the original metadata for the chosen format.
fn hint<'de, D: Deserializer<'de>, T: Deserialize<'de>>(de: D) -> Result<Option<T>, D::Error> {
    let raw = <&RawValue>::deserialize(de)?;
    Ok(serde_json::from_str(raw.get()).ok())
}

pub(crate) fn plans(request: &[u8]) -> Vec<Plan> {
    if request.len() > MAX_BYTES {
        return Vec::new();
    }
    let Ok(envelope) = serde_json::from_slice::<Envelope>(request) else {
        return Vec::new();
    };
    let mut plans = Vec::new();
    for (request, raw) in envelope.requests.items.into_iter().enumerate() {
        if plans.len() == MAX_PLANS {
            break;
        }
        if let Some(payload) = payload(raw) {
            let formats = payload
                .client_metadata
                .and_then(|m| m.pointer("/vp_formats_supported/zkp_req").cloned())
                .map(Rc::new);
            payload.dcql_query.append_plans(
                formats,
                request,
                &mut plans,
                payload.transaction_data.as_deref(),
            );
        }
    }
    plans
}

// OpenID4VP 1.0 A.3.1–A.3.2.2, RFC 7515 §7. Decode only the payload, never grant trust.
fn payload(raw: &RawValue) -> Option<Payload> {
    let call: Call<'_> = serde_json::from_str(raw.get()).ok()?;
    let data = call.data.get();
    let bytes = match call.protocol.as_str() {
        "openid4vp-v1-unsigned" => return serde_json::from_str(data).ok(),
        "openid4vp-v1-signed" => {
            let wrapped: Wrapped = serde_json::from_str(data).ok()?;
            let mut parts = wrapped.request.split('.');
            let (header, body, signature) = (parts.next()?, parts.next()?, parts.next()?);
            if header.is_empty() || signature.is_empty() || parts.next().is_some() {
                return None;
            }
            URL_SAFE_NO_PAD.decode(body).ok()?
        }
        "openid4vp-v1-multisigned" => {
            let wrapped = serde_json::from_str::<Wrapped>(data).ok();
            let json = wrapped.as_ref().map_or(data, |w| w.request.as_str());
            let jws: GeneralJws = serde_json::from_str(json).ok()?;
            if jws.signatures.is_empty() {
                return None;
            }
            URL_SAFE_NO_PAD.decode(jws.payload).ok()?
        }
        _ => return None,
    };
    serde_json::from_slice(&bytes).ok()
}

impl Credential {
    // OpenID4VP 1.0 B.2/B.3 and zkp_req §1.1. A proof request with no type hint
    // remains plausible for every credential of its source format, including age proofs.
    fn selector(
        self,
        query: usize,
        payment: Option<&payment::Payment>,
        formats: Option<Rc<serde_json::Value>>,
    ) -> Selector {
        let meta = self.meta.unwrap_or_default();
        let format = match self.format.as_deref() {
            Some("zkp_req") => Some(meta.source_format.as_deref().unwrap_or("mso_mdoc")),
            other => other,
        };
        let (format, types) = match format {
            Some("mso_mdoc") => (Some(Format::Mdoc), meta.doctype_value.into_iter().collect()),
            Some("dc+sd-jwt" | "vc+sd-jwt") => (
                Some(Format::SdJwt),
                meta.vct_values
                    .filter(|v| !v.clipped)
                    .map(|v| v.items)
                    .unwrap_or_default(),
            ),
            _ => (None, Vec::new()),
        };
        let zkp = self.format.as_deref() == Some("zkp_req");
        let proof = self.functions.as_ref().filter(|_| zkp).and_then(preview);
        let ambiguous = self.function_sets.is_some() || self.claim_sets.is_some();
        let proof_options = zkp.then(|| {
            self.function_sets
                .unwrap_or_else(|| vec![(0..proof.as_ref().map_or(0, Vec::len)).collect()])
        });
        let paths = self
            .claims
            .as_deref()
            .filter(|_| !zkp)
            .and_then(|raw| serde_json::from_str::<Prefix<Claim, MAX_QUERIES>>(raw.get()).ok())
            .filter(|list| !list.clipped)
            .map(|list| {
                let path = |c: &Claim| serde_json::to_string(&c.path).ok();
                match self.claim_sets {
                    None => vec![list.items.iter().filter_map(path).collect()],
                    Some(sets) if !sets.clipped => sets
                        .items
                        .into_iter()
                        .filter(|set| !set.clipped)
                        .filter_map(|set| {
                            set.items
                                .iter()
                                .map(|id| {
                                    path(list.items.iter().find(|c| c.id.as_ref() == Some(id))?)
                                })
                                .collect()
                        })
                        .collect(),
                    _ => Vec::new(),
                }
            })
            .unwrap_or_default();
        Selector {
            payment: payment
                .filter(|p| {
                    p.query == self.id
                        && self.format.as_deref() == Some("dc+sd-jwt")
                        && matches!(types.as_slice(), [name] if !name.is_empty())
                })
                .cloned(),
            paths,
            proof_options,
            formats,
            ambiguous,
            proof,
            query,
            format,
            types: types.into_iter().filter(|name| !name.is_empty()).collect(),
        }
    }
}

impl Query {
    fn append_plans(
        self,
        formats: Option<Rc<serde_json::Value>>,
        request: usize,
        plans: &mut Vec<Plan>,
        transaction_data: Option<&RawValue>,
    ) {
        let remaining = MAX_PLANS.saturating_sub(plans.len());
        let alternatives = self.alternatives(remaining);
        let payment = transaction_data
            .filter(|_| alternatives.is_some())
            .and_then(payment::preview);
        let selectors: Vec<_> = self
            .credentials
            .items
            .into_iter()
            .enumerate()
            .map(|(i, credential)| {
                Rc::new(credential.selector(i, payment.as_ref(), formats.clone()))
            })
            .collect();
        if let Some(choices) = alternatives {
            for indices in choices {
                let Some(slots) = indices
                    .into_iter()
                    .map(|i| selectors.get(i).cloned())
                    .collect::<Option<_>>()
                else {
                    continue;
                };
                plans.push(Plan {
                    request,
                    slots,
                    wallet_only: false,
                });
            }
        } else {
            // Overflow hints only open the wallet's chooser. No partial plan can preselect.
            plans.extend(selectors.into_iter().take(remaining).map(|selector| Plan {
                request,
                slots: vec![selector],
                wallet_only: true,
            }));
        }
    }

    // OpenID4VP 1.0 §6.4.2. The last set varies fastest. A shared query appears
    // only once in a choice, at the position of its first occurrence.
    fn alternatives(&self, limit: usize) -> Option<Vec<Vec<usize>>> {
        let credentials = &self.credentials.items;
        if self.credentials.clipped
            || credentials.iter().enumerate().any(|(i, c)| {
                c.id.is_empty() || credentials.iter().take(i).any(|prev| prev.id == c.id)
            })
            || credentials.iter().any(|c| {
                c.meta
                    .as_ref()
                    .and_then(|m| m.vct_values.as_ref())
                    .is_some_and(|v| v.clipped)
            })
        {
            return None;
        }
        if credentials.is_empty() {
            return Some(Vec::new());
        }
        let Some(sets) = &self.credential_sets else {
            return Some(vec![(0..credentials.len()).collect()]);
        };
        if sets.clipped || sets.items.is_empty() {
            return None;
        }
        let mut prefixes = vec![Vec::new()];
        for set in &sets.items {
            let count = set
                .options
                .items
                .len()
                .saturating_add(usize::from(set.required == Some(false)));
            if set.options.clipped
                || set.options.items.is_empty()
                || prefixes.len().saturating_mul(count) > limit
            {
                return None;
            }
            let mut options = Vec::new();
            for option in &set.options.items {
                if option.clipped || option.items.is_empty() {
                    return None;
                }
                let indices = option
                    .items
                    .iter()
                    .map(|id| credentials.iter().position(|c| c.id == *id))
                    .collect::<Option<Vec<_>>>()?;
                options.push(indices);
            }
            if set.required == Some(false) {
                options.push(Vec::new());
            }
            let mut next = Vec::new();
            for prefix in prefixes {
                for option in &options {
                    let mut choice = prefix.clone();
                    for &index in option {
                        if !choice.contains(&index) {
                            choice.push(index);
                        }
                    }
                    if !next.contains(&choice) {
                        next.push(choice);
                    }
                }
            }
            prefixes = next;
        }
        // Match Request::query_order in the wallet. Slot order follows each
        // query's first appearance across alternatives, including unavailable ones.
        let mut order = Vec::new();
        for &index in prefixes.iter().flatten() {
            if !order.contains(&index) {
                order.push(index);
            }
        }
        let mut choices = Vec::new();
        for offered in prefixes {
            let slots: Vec<_> = order
                .iter()
                .copied()
                .filter(|i| offered.contains(i))
                .collect();
            if !slots.is_empty() && !choices.contains(&slots) {
                choices.push(slots);
            }
        }
        Some(choices)
    }
}
