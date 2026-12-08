//! G3: one fixture per refusal rule, each with the exact typed error it must give.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod refusal_cases;
mod support;

use serde_json::value::RawValue;
use serde_json::{json, Value};
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::ids::{ClientId, Origin};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::modes::DirectPostJwt;
use siros_openid4vp::request::Query;
use siros_openid4vp::routing::{ChannelKind, Mode, ModeName};
use siros_testkit::TestMode;
use siros_trust::Certificate;
use siros_zkp_catalogues::attestation::{SecretSeed, Unusable};
use siros_zkp_catalogues::catalogue::{CatalogueRule, ContextFault, NymAuthQuery, ParamFault, Prf};
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::outcome::{CredentialCode, InvalidRequest, ItemCode, ZkpError};
use siros_zkp_catalogues::policy::{
    signed_and_encrypted, ClientIdFault, DcApiProtocol, PolicyRequest, PolicyRule, RequestRefusal,
};
use siros_zkp_catalogues::presenter::{Answer, ProveError, Unanswerable};
use siros_zkp_catalogues::prover::{ProofFailure, ProverFailure};
use siros_zkp_catalogues::request::NymAuthRequest;
use siros_zkp_catalogues::request_object::{check_request, Channel, Signing};
use siros_zkp_catalogues::system::{NymAuthSystem, Unsupported};
use siros_zkp_catalogues::testing::read_query;
use siros_zkp_catalogues::verifier_id::{
    Intermediary, LengthError, VerifierId, VerifierIdForm, VerifierIdRule,
};
use siros_zkp_catalogues::verify::{
    verify, IssuerKeySetError, OwnQueryFault, ProofEncodingFault, ProofTimeError, Rejection,
    ResultsFault, Tolerance, VerifyInput,
};
use siros_zkp_req::{ArrayIndex, CborFault, MemberFault, Unsupported as CborUnsupported};
use siros_zkp_req::{
    EncodingError, IdentifierFault, InputName, ItemIndex, OptionFault, PairRefusal, ProofBackend,
    ProofContent, ProofEnvelope, ReqSetIndex, RequestRule, ResultKey, ReturnFault,
    StructureRejection, TypeValueFault, ZkProof, ZkpFormats, ZkpPresentation, ZkpReqQuery,
};
use support::*;
use zeroize::Zeroizing;

/// What a fixture gives.
#[derive(Debug, PartialEq)]
enum Got {
    Dcql(&'static str),
    Invalid(InvalidRequest),
    Unsupported(PairRefusal<Unsupported>),
    Credential(Vec<CredentialCode>),
    Unanswerable(Unanswerable),
    Prove(ProveError),
    Verify(Rejection),
    Policy(PolicyRule),
    VerifierId(VerifierIdRule),
    /// The wallet admits the request under this `verifier_id`.
    Identified(String),
    Accepted,
}

fn protocol(rule: RequestRule) -> Got {
    Got::Invalid(InvalidRequest::Protocol(rule))
}

fn catalogue(rule: CatalogueRule) -> Got {
    Got::Invalid(InvalidRequest::Catalogue(rule))
}

fn ds() -> Issuer {
    Issuer::root(0x11, "Test Document Signer")
}

/// The nym_auth query of `query` and the Verifier's formats of `metadata`.
fn parsed(query: &Value, metadata: &Value) -> Result<(NymAuthQuery, ZkpFormats), Got> {
    let invalid = |rule: InvalidRequest| Got::Invalid(rule);
    let parsed = read_query(query, ZkpReqQuery::parse)
        .map_err(|refusal| Got::Dcql(refusal.rule().id()))?
        .map_err(|r| invalid(r.into()))?;
    let formats = ZkpFormats::from_client_metadata(metadata).map_err(|r| invalid(r.into()))?;
    let nym = NymAuthQuery::from_query(parsed)
        .map_err(|r| invalid(r.into()))?
        .nym_auth()
        .expect("a nym_auth query");
    Ok((nym, formats))
}

/// The answer of `query`'s first option with a usable Longfellow pair by the credential `data`
/// with `seed`, at the proof time: the request rules, the pair, the credential tests and the
/// items.
fn answered(query: &Value, metadata: &Value, data: &str, seed: [u8; 16]) -> Got {
    let now = DateTime::from_unix(NOW).unwrap();
    let (nym, formats) = match parsed(query, metadata) {
        Ok(parsed) => parsed,
        Err(got) => return got,
    };
    let pairs: Vec<_> = nym
        .options()
        .map(|option| option.pair(&formats, NymAuthSystem::LongfellowV1, now.date()))
        .collect();
    let pair = match pairs.iter().position(Result::is_ok) {
        Some(position) => pairs.into_iter().nth(position).unwrap().unwrap(),
        None => return Got::Unsupported(pairs.into_iter().next().unwrap().unwrap_err()),
    };
    let usable = match usable(query, &nym, data, now) {
        Ok(usable) => usable,
        Err(Presenting::Unusable(unusable @ (Unusable::Fails(_) | Unusable::Unreadable(_)))) => {
            return Got::Credential(unusable.codes().to_vec())
        }
        Err(other) => panic!("{other:?}"),
    };
    match Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(seed))) {
        Ok(_) => Got::Accepted,
        Err(unanswerable) => Got::Unanswerable(unanswerable),
    }
}

/// The `zkp_req` reading of the nym_auth Credential Query whose `zkp_req` members are `members`,
/// written as text, after the core's DCQL reader.
fn read_zkp_text(members: &str) -> Got {
    let dcql = format!(
        r#"{{"credentials": [{{"id": "nym", "format": "zkp_req", "meta": {{"source_format": "mso_mdoc", "doctype_value": "{DOCTYPE}"}}, {members}}}]}}"#
    );
    let dcql = RawValue::from_string(dcql).unwrap();
    let queries = match Query::read_all(&dcql) {
        Ok(queries) => queries,
        Err(refusal) => return Got::Dcql(refusal.rule().id()),
    };
    match ZkpReqQuery::parse(&queries[0]) {
        Ok(_) => Got::Accepted,
        Err(rule) => protocol(rule),
    }
}

/// Answers `query` after `edit` with the default credential.
fn match_query_edit(edit: impl FnOnce(&mut Value)) -> Got {
    let mut q = query(Some("18+"), false);
    edit(&mut q);
    answered(
        &q,
        &client_metadata(),
        &issue(&ds(), &Spec::default()),
        SEED,
    )
}

fn match_metadata_edit(edit: impl FnOnce(&mut Value)) -> Got {
    let mut metadata = client_metadata();
    edit(&mut metadata);
    answered(
        &query(None, false),
        &metadata,
        &issue(&ds(), &Spec::default()),
        SEED,
    )
}

fn match_credential(spec: Spec, range: Option<&str>, seed: [u8; 16]) -> Got {
    answered(
        &query(range, false),
        &client_metadata(),
        &issue(&ds(), &spec),
        seed,
    )
}

/// Proves the default credential with this device key and prover.
fn prove(device: u8, fail: Option<ProverFailure>) -> Got {
    let q = query(None, false);
    let data = issue(&ds(), &Spec::default());
    let request = signed_request(&q, NONCE);
    let prepared = request
        .authenticated(|request| prepared(NymAuthSystem::LongfellowV1, &q, &data, &SEED, request))
        .unwrap();
    match present(&prepared, device, &TestProver { fail }) {
        Ok(_) => Got::Accepted,
        Err(e) => Got::Prove(e),
    }
}

/// The policy's verdict on the edited request, its Verifier's metadata stating the encryption
/// key.
fn policy(edit: impl FnOnce(&mut Value), signing: Signing, channel: Channel) -> Got {
    policy_with(edit, signing, channel, &[encryption_jwk()])
}

/// The policy's verdict on the edited request, its Verifier's metadata stating `keys`.
fn policy_with(
    edit: impl FnOnce(&mut Value),
    signing: Signing,
    channel: Channel,
    keys: &[Value],
) -> Got {
    let mut request = request_object(&query(None, false), NONCE);
    edit(&mut request);
    match check_request(&request, signing, channel, keys, &registry()) {
        Ok(_) => Got::Accepted,
        Err(rule) => Got::Policy(rule),
    }
}

/// A signed request by URI under [`CLIENT_ID`], which the core routes to `mode`, as the policy
/// reads it.
struct Routed {
    client: ClientId<'static>,
    mode: ModeName,
}

impl PolicyRequest for Routed {
    fn client(&self) -> Option<&ClientId<'_>> {
        Some(&self.client)
    }

    fn dc_api_request(&self) -> Option<DcApiProtocol> {
        None
    }

    fn response_mode(&self) -> Option<ModeName> {
        Some(self.mode)
    }

    fn verifier_info(&self) -> Option<&Node<'_>> {
        None
    }

    fn facts(&self) -> Option<&Object<'static>> {
        None
    }
}

/// nym_auth catalogue, "Response confidentiality": a redirect request's mode is `direct_post.cwt`
/// (`zkp_req`, Section 6.2) or `direct_post.jwt`, and its answer is sealed. The Verifier's
/// `check_request` and the wallet's `signed_and_encrypted` give one verdict.
/// `direct_post.cwt` passes once a registration seals it (design doc, decision 14).
#[test]
fn one_response_mode_rule() {
    let cwt = ModeName::new("direct_post.cwt").unwrap();
    let unnamed = ModeName::new("direct_post.sealed").unwrap();
    let refused = Some(PolicyRule::ResponseMode);
    // A mode, how a registration adds it (sealed, in the clear, or not at all), the verdict.
    let cases = [
        (DirectPostJwt.name(), None, None),
        (cwt, Some(true), None),
        (cwt, Some(false), refused),
        (cwt, None, refused),
        (unnamed, Some(true), refused),
    ];
    for (mode, sealed, want) in cases {
        let registry = registry_with(|builder| match sealed {
            Some(true) => builder.jwe_mode(TestMode::new(mode, ChannelKind::Uri)),
            Some(false) => builder.mode(TestMode::new(mode, ChannelKind::Uri)),
            None => {}
        });
        let mut request = request_object(&query(None, false), NONCE);
        request["response_mode"] = json!(mode.as_str());
        let checked = check_request(
            &request,
            Signing::Signed,
            Channel::Redirect,
            &[encryption_jwk()],
            &registry,
        )
        .err();
        assert_eq!(checked, want, "check_request, {mode} {sealed:?}");
        let routed = Routed {
            client: ClientId::parse(CLIENT_ID.to_owned()).unwrap(),
            mode,
        };
        let policed = match signed_and_encrypted(&routed, &registry) {
            Ok(_) => None,
            Err(RequestRefusal::Policy(rule)) => Some(rule),
            Err(refusal) => panic!("{refusal:?}"),
        };
        assert_eq!(policed, want, "signed_and_encrypted, {mode} {sealed:?}");
    }
}

/// A registration certificate (ETSI TS 119 475) whose payload names an intermediary, as
/// `verifier_info` carries it (OpenID4VP 1.0, Section 5.1). The wallet reads no payload.
const REGISTRATION_CERT: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJWQVRCRS0wODc2ODY2MTQyIiwiaW50ZXJtZWRpYXJ5Ijp7InN1YiI6IlZBVEZSLTEyMzQ1Njc4OTAxIiwibmFtZSI6ImJyb2tlci5leGFtcGxlIn19.c2ln";

/// `verifier_info` with [`REGISTRATION_CERT`].
fn registration_cert() -> Value {
    json!([{"format": "registration_cert", "data": REGISTRATION_CERT}])
}

/// What the wallet makes, in the form `form`, of the signed request that carries
/// `verifier_info`, under a trust decision that states `facts`.
fn stated(form: VerifierIdForm, verifier_info: Option<Value>, facts: Option<&str>) -> Got {
    let mut object = request_object(&query(None, false), NONCE);
    if let Some(verifier_info) = verifier_info {
        object["verifier_info"] = verifier_info;
    }
    let facts = facts.map(|facts| match Node::parse(facts).unwrap().into_owned() {
        Node::Object(facts) => facts,
        _ => panic!("facts are an object"),
    });
    signed_object(&object).authenticated_stating(facts, |request| {
        match NymAuthRequest::new(request, form, &registry()) {
            Ok(request) => Got::Identified(request.session().verifier_id.as_str().to_owned()),
            Err(RequestRefusal::Policy(rule)) => Got::Policy(rule),
            Err(RequestRefusal::VerifierId(rule)) => Got::VerifierId(rule),
            Err(RequestRefusal::Transcript) => panic!("the transcript encodes"),
        }
    })
}

fn verifier_id(result: Result<VerifierId, VerifierIdRule>) -> Got {
    match result {
        Ok(_) => Got::Accepted,
        Err(rule) => Got::VerifierId(rule),
    }
}

/// An honest presentation for `query`, made with `system`.
fn honest(system: NymAuthSystem, query: &Value) -> Vec<u8> {
    let data = issue(&ds(), &Spec::default());
    let request = signed_request(query, NONCE);
    let prepared = request
        .authenticated(|request| prepared(system, query, &data, &SEED, request))
        .unwrap();
    present(
        &prepared,
        Spec::default().device,
        &TestProver { fail: None },
    )
    .unwrap()
    .encode()
    .unwrap()
}

fn sets_query() -> Value {
    let mut q = query(Some("18+"), true);
    q["_req_sets"] = json!([[0, 1], [0]]);
    q
}

struct Verifying {
    query: Value,
    metadata: Value,
    trust_anchors: Vec<Certificate>,
    now: DateTime,
}

impl Default for Verifying {
    fn default() -> Self {
        Self {
            query: sets_query(),
            metadata: client_metadata(),
            trust_anchors: vec![Certificate::parse(&ds().der).unwrap()],
            now: DateTime::from_unix(NOW + 5).unwrap(),
        }
    }
}

fn verified(v: Verifying, bytes: &[u8]) -> Got {
    let result = verify(
        &VerifyInput {
            query: &v.query,
            client_metadata: &v.metadata,
            session: &session(&v.query, NONCE),
            presentation: bytes,
            now: v.now,
            tolerance: Tolerance::seconds(60, 600),
            trust_anchors: &v.trust_anchors,
        },
        &TestVerifier,
    );
    match result {
        Ok(_) => Got::Accepted,
        Err(r) => Got::Verify(r),
    }
}

/// Verifies the honest Longfellow presentation after `edit`.
fn verify_edit(edit: impl FnOnce(&mut ZkpPresentation)) -> Got {
    verify_edit_as(NymAuthSystem::LongfellowV1, Verifying::default(), edit)
}

fn verify_edit_as(
    system: NymAuthSystem,
    v: Verifying,
    edit: impl FnOnce(&mut ZkpPresentation),
) -> Got {
    let mut p = ZkpPresentation::decode(&honest(system, &sets_query())).unwrap();
    edit(&mut p);
    verified(v, &p.encode().unwrap())
}

fn edit_envelope(p: &mut ZkpPresentation, edit: impl FnOnce(&mut ProofEnvelope)) {
    let mut envelope = ProofEnvelope::decode(&p.proof).unwrap();
    edit(&mut envelope);
    p.proof = envelope.encode().unwrap();
}

fn set_input(envelope: &mut ProofEnvelope, name: &str, value: Cbor) {
    for (k, v) in &mut envelope.inputs {
        if k.as_str() == name {
            *v = value.clone();
        }
    }
}

fn set_result(p: &mut ZkpPresentation, handle: &str, value: Option<Cbor>) {
    p.results.retain(|(k, _)| k.as_str() != handle);
    if let Some(value) = value {
        p.results.push((ResultKey::new(handle), value));
    }
}

/// `zk_proof` without its last byte.
fn shortened(zk_proof: &ZkProof) -> ZkProof {
    let bytes = zk_proof.as_bytes();
    ZkProof::new(bytes[..bytes.len() - 1].to_vec())
}

fn credential_error(code: CredentialCode) -> Got {
    Got::Credential(vec![code])
}

#[test]
fn every_refusal_rule() {
    let cases = refusal_cases::all();
    // The honest inputs each fixture edits are accepted: each fixture breaks only its rule.
    assert_eq!(match_query_edit(|_| {}), Got::Accepted);
    assert_eq!(
        read_zkp_text(r#""_req": [{"fn_id": "pseudonym", "return": "nym"}], "_req_sets": [[0]]"#),
        Got::Accepted
    );
    assert_eq!(prove(Spec::default().device, None), Got::Accepted);
    assert_eq!(verify_edit(|_| {}), Got::Accepted);
    assert_eq!(
        policy(|_| {}, Signing::Signed, Channel::Redirect),
        Got::Accepted
    );
    // nym_auth catalogue, "Verifier identity": the trust service's verdict on the registration
    // certificate admits it, and the `semantic` form takes the certificate's identifier.
    let verdict = r#"{"semantics_identifier": "VATFR-12345678901",
        "registration_cert": {"semantics_identifier": "VATBE-0876866142"}}"#;
    assert_eq!(
        stated(
            VerifierIdForm::X509SanDns,
            Some(registration_cert()),
            Some(verdict)
        ),
        Got::Identified(CLIENT_ID.to_owned())
    );
    assert_eq!(
        stated(
            VerifierIdForm::Semantic,
            Some(registration_cert()),
            Some(verdict)
        ),
        Got::Identified("semantic_id:VATBE-0876866142".to_owned())
    );
    assert_eq!(
        stated(
            VerifierIdForm::Semantic,
            None,
            Some(r#"{"semantics_identifier": "VATFR-12345678901"}"#)
        ),
        Got::Identified("semantic_id:VATFR-12345678901".to_owned())
    );
    let failures: Vec<String> = cases
        .into_iter()
        .filter(|(_, got, want)| got != want)
        .map(|(name, got, want)| format!("{name}: got {got:?}, want {want:?}"))
        .collect();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The honest presentation of a query without `_req_sets`, with a `req_set` added.
fn edited_no_sets() -> Vec<u8> {
    let mut p = ZkpPresentation::decode(&honest(
        NymAuthSystem::LongfellowV1,
        &query(Some("18+"), true),
    ))
    .unwrap();
    p.req_set = Some(ReqSetIndex::new(0));
    p.encode().unwrap()
}
