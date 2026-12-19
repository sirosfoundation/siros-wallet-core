//! nym_auth 0.7's vectors of the public nym_auth rulebook, as the wallet's chain takes them: the
//! credential, the opening, both sessions and the expected values.
//!
//! - The decoy-digest vectors: `test-vectors/nym_auth_v0.7/`, branch `zkp-req-split`, commit
//!   `8fafd9c`, copied unchanged into `vectors/nym_auth_v0.7/`.
//! - The honest item-layout vectors: `test-vectors/nym_auth_v0.7_item/`, the same branch at
//!   commit `f65ebd8`, copied unchanged into `vectors/nym_auth_v0.7_item/`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use siros_mdoc::SessionTranscript;
use siros_openid4vp::ids::ClientId;
use siros_trust::Certificate;
use siros_zkp_req::ZkpFormats;
use zeroize::Zeroizing;

use super::presenting::{nym_query, usable, Presenting};
use super::{encryption_jwk, DOCTYPE};
use crate::attestation::SecretSeed;
use crate::date::DateTime;
use crate::presenter::{Answer, Prepared, Session};
use crate::signature::{Signature, SignatureAlgorithm};
use crate::system::NymAuthSystem;
use crate::verifier_id::{Intermediary, VerifierId};

/// The system identifier of `systems/longfellow-nym_auth-0.7.md`.
pub const SYSTEM_ID: &str =
    "urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd";

/// The system identifier of `systems/longfellow-nym_auth-0.7-item.md`.
pub const ITEM_SYSTEM_ID: &str =
    "urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173";

/// One vector file.
pub struct Vector {
    /// The file's name.
    pub name: &'static str,
    /// Its content.
    pub json: Value,
    /// The system that reads its layout.
    system: NymAuthSystem,
}

/// The channels of a vector's sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel07 {
    /// `sessions.redirect`: `OpenID4VPHandover`.
    Redirect,
    /// `sessions.dcapi`: `OpenID4VPDCAPIHandover`.
    DcApi,
}

impl Channel07 {
    fn key(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::DcApi => "dcapi",
        }
    }
}

/// The default vectors, `_zero_psc` (a `psc` of 32 zero bytes) and `_odd_y` (a device key with
/// an odd y).
pub fn vectors() -> [Vector; 3] {
    let read = |name: &'static str, text: &str| Vector {
        name,
        json: serde_json::from_str(text).unwrap(),
        system: NymAuthSystem::LongfellowV07,
    };
    [
        read(
            "nym_auth_v07_vectors.json",
            include_str!("vectors/nym_auth_v0.7/nym_auth_v07_vectors.json"),
        ),
        read(
            "nym_auth_v07_vectors_zero_psc.json",
            include_str!("vectors/nym_auth_v0.7/nym_auth_v07_vectors_zero_psc.json"),
        ),
        read(
            "nym_auth_v07_vectors_odd_y.json",
            include_str!("vectors/nym_auth_v0.7/nym_auth_v07_vectors_odd_y.json"),
        ),
    ]
}

/// The honest item-layout vectors: `item_iso` and `item_reordered` of the nym_auth `docType` in
/// two encodings, and `pid`, a PID that also carries `bsc` and `psc`.
pub fn item_vectors() -> [Vector; 3] {
    let read = |name: &'static str, text: &str| Vector {
        name,
        json: serde_json::from_str(text).unwrap(),
        system: NymAuthSystem::LongfellowV07Item,
    };
    [
        read(
            "vectors_item_iso.json",
            include_str!("vectors/nym_auth_v0.7_item/vectors_item_iso.json"),
        ),
        read(
            "vectors_item_reordered.json",
            include_str!("vectors/nym_auth_v0.7_item/vectors_item_reordered.json"),
        ),
        read(
            "vectors_pid.json",
            include_str!("vectors/nym_auth_v0.7_item/vectors_pid.json"),
        ),
    ]
}

/// The bytes of a hex text.
pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

impl Vector {
    fn hex(&self, pointer: &str) -> Vec<u8> {
        unhex(self.json.pointer(pointer).unwrap().as_str().unwrap())
    }

    /// The `IssuerSigned`, base64url as the wallet stores it.
    pub fn data(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.hex("/issuer_signed_cbor"))
    }

    /// `holder_openings.secret_seed`.
    pub fn secret_seed(&self) -> [u8; 16] {
        self.hex("/holder_openings/secret_seed").try_into().unwrap()
    }

    /// `holder_openings.private_seed`; `None` for the `psc` of 32 zero bytes.
    pub fn private_seed(&self) -> Option<[u8; 16]> {
        self.json["holder_openings"]["private_seed"]
            .as_str()
            .map(|seed| unhex(seed).try_into().unwrap())
    }

    /// `expected.age_check.proof_time`.
    pub fn proof_time(&self) -> DateTime {
        DateTime::parse(
            self.json["expected"]["age_check"]["proof_time"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }

    /// The system that reads the vector's layout.
    pub fn system(&self) -> NymAuthSystem {
        self.system
    }

    /// The same vector with the matching experimental proof system.
    #[must_use]
    pub fn v2(mut self) -> Self {
        self.system = match self.system {
            NymAuthSystem::LongfellowV07Item => NymAuthSystem::LongfellowV2Item,
            NymAuthSystem::LongfellowV07 => NymAuthSystem::LongfellowV2Compact,
            other => other,
        };
        self
    }

    /// The same credential offered with its predicate-only SSC circuit.
    #[must_use]
    pub fn age_only(mut self) -> Self {
        self.system = match self.system {
            NymAuthSystem::LongfellowV07Item | NymAuthSystem::LongfellowV2Item => {
                NymAuthSystem::LongfellowV2ItemAge
            }
            NymAuthSystem::LongfellowV07 | NymAuthSystem::LongfellowV2Compact => {
                NymAuthSystem::LongfellowV2CompactAge
            }
            other => other,
        };
        self
    }

    /// The credential's `docType`: `doc_type`, or the nym_auth `docType` of the decoy-digest
    /// layout, whose vectors name none.
    pub fn doc_type(&self) -> &str {
        self.json["doc_type"].as_str().unwrap_or(DOCTYPE)
    }

    /// The query for the vector's `docType`: `pseudonym` with `known-offender-matching-ssc` and
    /// `prf` `aes-128`, returned as `nym`, and `age_check` with `range` when given.
    /// On [`Self::age_only`] this asks only the age assertion (default `16+`).
    pub fn query(&self, range: Option<&str>) -> Value {
        let mut query = query07(range);
        if self.system.age_only() {
            query["_req"] =
                json!([{"fn_id": "age_check", "params": {"range": range.unwrap_or("16+")}}]);
        }
        query["meta"]["doctype_value"] = json!(self.doc_type());
        query
    }

    /// `client_metadata` listing the vector's system and its selected backend.
    pub fn client_metadata(&self) -> Value {
        json!({
            "jwks": {"keys": [encryption_jwk()]},
            "vp_formats_supported": {"zkp_req": {
                "proof_backend_values": self.system.backends().iter().map(|b| b.as_str()).collect::<Vec<_>>(),
                "system_id_values": [self.system.id().as_str()]
            }}
        })
    }

    /// The session of `channel`: its transcript and `expected.pseudonym_inputs.verifier_id`, in
    /// the `x509_san_dns` form. The transcript is `[null, null, Handover]`, the `Handover` the
    /// channel's name and `handover_hash` (OpenID4VP 1.0, B.2.6).
    pub fn session(&self, channel: Channel07) -> Session {
        let verifier_id = self.json["expected"]["pseudonym_inputs"]["verifier_id"]
            .as_str()
            .unwrap();
        let name: &[u8] = match channel {
            Channel07::Redirect => b"\x71OpenID4VPHandover",
            Channel07::DcApi => b"\x76OpenID4VPDCAPIHandover",
        };
        let mut transcript = b"\x83\xf6\xf6\x82".to_vec();
        transcript.extend_from_slice(name);
        transcript.extend_from_slice(b"\x58\x20");
        transcript.extend(self.hex(&format!("/sessions/{}/handover_hash", channel.key())));
        Session {
            transcript: SessionTranscript::decode(transcript).unwrap(),
            verifier_id: VerifierId::x509_san_dns(
                &ClientId::parse(verifier_id).unwrap(),
                Intermediary::Absent,
            )
            .unwrap(),
        }
    }

    /// The device key's `Sig_structure` over `DeviceAuthenticationBytes` in `channel`.
    pub fn device_sig_structure(&self, channel: Channel07) -> Vec<u8> {
        self.hex(&format!("/sessions/{}/device_sig_structure", channel.key()))
    }

    /// The device key's ES256 signature in `channel`.
    pub fn device_signature(&self, channel: Channel07) -> Signature {
        Signature::parse(
            SignatureAlgorithm::Es256,
            &self.hex(&format!("/sessions/{}/device_signature_r_s", channel.key())),
        )
        .unwrap()
    }

    /// The pseudonym of `known-offender-matching-ssc` under `secret_seed`, from the vector's
    /// AES-128 known answers.
    pub fn pseudonym(&self) -> Vec<u8> {
        let answers = self.json["aes128_kat"]["pseudonym"].as_array().unwrap();
        let answer = answers
            .iter()
            .find(|answer| {
                answer["config"] == "known-offender-matching-ssc" && answer["seed"] == "secret_seed"
            })
            .unwrap();
        unhex(answer["pseudonym"].as_str().unwrap())
    }

    /// `keys.device.d`, the device key's scalar.
    pub fn device_key(&self) -> p256::ecdsa::SigningKey {
        let scalar: [u8; 32] = self.hex("/keys/device/d").try_into().unwrap();
        p256::ecdsa::SigningKey::from_bytes(&scalar.into()).unwrap()
    }

    /// The IACA certificate, the Verifier's trust anchor.
    pub fn trust_anchor(&self) -> Certificate {
        Certificate::parse(&self.hex("/keys/iaca/cert_der")).unwrap()
    }
}

/// A nym_auth query for 0.7's system: `pseudonym` with `known-offender-matching-ssc` and `prf`
/// `aes-128`, returned as `nym`, and `age_check` with `range` when given.
pub fn query07(range: Option<&str>) -> Value {
    let mut req = vec![json!({"fn_id": "pseudonym", "return": "nym",
        "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "aes-128"}})];
    if let Some(range) = range {
        req.push(json!({"fn_id": "age_check", "params": {"range": range}}));
    }
    json!({"id": "nym", "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": DOCTYPE}, "_req": req})
}

/// `client_metadata` listing the 0.7 decoy-digest system.
pub fn client_metadata07() -> Value {
    json!({
        "jwks": {"keys": [encryption_jwk()]},
        "vp_formats_supported": {"zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1"],
            "system_id_values": [SYSTEM_ID]
        }}
    })
}

/// The answer of `query` with the vector's credential, opened by `seed`, at the vector's proof
/// time, on the vector's system.
///
/// # Errors
///
/// [`Presenting`]: the first step that fails.
pub fn answer07<'q>(
    vector: &Vector,
    query: &Value,
    nym: &'q crate::catalogue::NymAuthQuery,
    seed: &[u8; 16],
) -> Result<Answer<'q>, Presenting> {
    let now = vector.proof_time();
    let formats = ZkpFormats::from_client_metadata(&vector.client_metadata()).unwrap();
    let (pairs, refusals): (Vec<_>, Vec<_>) = nym
        .options()
        .map(|option| option.pair(&formats, vector.system(), now.date()))
        .partition(Result::is_ok);
    let pair = pairs.into_iter().find_map(Result::ok).ok_or_else(|| {
        Presenting::NoPair(refusals.into_iter().filter_map(Result::err).collect())
    })?;
    let usable = usable(query, nym, &vector.data(), now)?;
    Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(*seed)))
        .map_err(Presenting::Unanswerable)
}

/// The prepared presentation of `query` in `channel`'s session, with the vector's opening.
///
/// # Errors
///
/// [`Presenting`]: the first step that fails.
pub fn prepared07(
    vector: &Vector,
    query: &Value,
    channel: Channel07,
) -> Result<Prepared, Presenting> {
    let nym = nym_query(query);
    let answer = answer07(vector, query, &nym, &vector.secret_seed())?;
    Prepared::in_session(answer, &vector.session(channel)).map_err(Presenting::Prove)
}

impl Vector {
    /// Reissue an item-layout vector using its public test key, omitting both `psc` and
    /// its MSO digest. The device and sessions are unchanged (ISO 18013-5 §9.1.3).
    ///
    /// # Panics
    ///
    /// Panics if the fixture is not one of [`item_vectors`].
    #[must_use]
    pub fn without_psc(mut self) -> Self {
        use super::{encoded, sha256, text, uint, Cbor};
        use crate::layout::V07_NAMESPACE;
        use p256::ecdsa::{signature::Signer, SigningKey};
        use siros_mdoc::stored::StoredMdoc;
        use siros_openid4vp::cbor;

        fn member<'a>(map: &'a mut Cbor, name: &str) -> &'a mut Cbor {
            map.as_map_mut()
                .unwrap()
                .iter_mut()
                .find(|(key, _)| key.as_text() == Some(name))
                .map(|(_, value)| value)
                .unwrap()
        }
        fn hex(bytes: &[u8]) -> Value {
            Value::String(bytes.iter().map(|b| format!("{b:02x}")).collect())
        }

        let mdoc = StoredMdoc::parse(&self.data()).unwrap();
        let psc = mdoc
            .name_spaces()
            .iter()
            .filter(|space| *space.name() == V07_NAMESPACE)
            .flat_map(|space| space.items())
            .find(|item| *item.identifier() == "psc")
            .unwrap();
        let mut signed = encoded(mdoc.issuer_signed().to_vec());
        let items = member(member(&mut signed, "nameSpaces"), V07_NAMESPACE);
        let removed = encoded(psc.bytes().to_vec());
        items
            .as_array_mut()
            .unwrap()
            .retain(|value| *value != removed);

        let mut mso = encoded(self.hex("/mso"));
        let digests = member(member(&mut mso, "valueDigests"), V07_NAMESPACE);
        digests
            .as_map_mut()
            .unwrap()
            .retain(|(key, _)| *key != uint(psc.digest_id().value()));
        let mso = cbor::encode(&mso).unwrap();
        let auth = member(&mut signed, "issuerAuth").as_array_mut().unwrap();
        auth[2] =
            Cbor::Bytes(cbor::encode(&Cbor::Tag(24, Box::new(Cbor::Bytes(mso.clone())))).unwrap());
        let input = cbor::encode(&Cbor::Array(vec![
            text("Signature1"),
            auth[0].clone(),
            Cbor::Bytes(Vec::new()),
            auth[2].clone(),
        ]))
        .unwrap();
        let key = SigningKey::from_slice(&self.hex("/keys/document_signer/d")).unwrap();
        let signature: p256::ecdsa::Signature = key.sign(&input);
        auth[3] = Cbor::Bytes(signature.to_bytes().to_vec());

        self.json["issuer_signed_cbor"] = hex(&cbor::encode(&signed).unwrap());
        self.json["mso"] = hex(&mso);
        self.json["mso_length"] = json!(mso.len());
        let auth = &mut self.json["issuer_auth"];
        auth["sig_structure"] = hex(&input);
        auth["sig_structure_length"] = json!(input.len());
        auth["e"] = hex(&sha256(&input));
        auth["signature_r_s"] = hex(&signature.to_bytes());
        let removed = hex(psc.bytes());
        self.json["items"]
            .as_array_mut()
            .unwrap()
            .retain(|item| item["item_bytes_tag24"] != removed);
        self.json["commitments"]
            .as_object_mut()
            .unwrap()
            .remove("psc");
        self.json["holder_openings"]["private_seed"] = Value::Null;
        self
    }
}
