//! Go's C entry point for experimental Longfellow v2 verification.
//! Inspect once for issuer policy, then verify with the approved certificate
//! and pinned circuit. See `include/siros_zkp_go_ffi.h` for the wire contract.

#![deny(missing_docs, unsafe_op_in_unsafe_fn)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use siros_mdoc::SessionTranscript;
use siros_openid4vp::{cbor::Value as Cbor, ids::ClientId, json::Node};
use siros_zkp_backend_longfellow::v2::V2;
use siros_zkp_catalogues::{
    artifact::Pinned,
    date::DateTime,
    presenter::Session,
    system::NymAuthSystem,
    verifier_id::{Intermediary, VerifierId},
    verify::{check_presentation, verify_for_issuer, Tolerance, VerifyInput},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    query: Value,
    metadata: Value,
    transcript: String,
    verifier: String,
    now: i64,
    skew: u32,
    max_age: u32,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Reply {
    Inspect {
        system: String,
        issuer: String,
    },
    Verified {
        system: String,
        time: i64,
        #[serde(rename = "reqSet")]
        req_set: Option<u64>,
        age: bool,
        pseudonyms: Map<String, Value>,
    },
}

#[repr(i32)]
enum Error {
    Rejected = -1,
    Session = -2,
    Circuit = -3,
    Fault = -4,
}

fn run(
    request: &[u8],
    presentation: &[u8],
    approved: &[u8],
    archive: &[u8],
) -> Result<Reply, Error> {
    let text = std::str::from_utf8(request).map_err(|_| Error::Session)?;
    // Reject duplicate members before deserializing query and metadata into maps.
    Node::parse(text).map_err(|_| Error::Session)?;
    let r: Request = serde_json::from_str(text).map_err(|_| Error::Session)?;
    let now = DateTime::from_unix(r.now).ok_or(Error::Session)?;
    let tolerance = Tolerance::seconds(r.skew, r.max_age);
    let id = ClientId::parse(r.verifier).map_err(|_| Error::Session)?;
    let session = Session {
        transcript: SessionTranscript::decode(
            STANDARD.decode(r.transcript).map_err(|_| Error::Session)?,
        )
        .map_err(|_| Error::Session)?,
        verifier_id: VerifierId::x509_san_dns(&id, Intermediary::Absent)
            .map_err(|_| Error::Session)?,
    };

    let checked =
        check_presentation(&r.query, &r.metadata, presentation).map_err(|_| Error::Rejected)?;
    let system = checked.system();
    if !matches!(
        system,
        NymAuthSystem::LongfellowV2Compact
            | NymAuthSystem::LongfellowV2Item
            | NymAuthSystem::LongfellowV2CompactAge
            | NymAuthSystem::LongfellowV2ItemAge
    ) || !tolerance.admits(now, checked.proof_time())
    {
        return Err(Error::Rejected);
    }
    if approved.is_empty() && archive.is_empty() {
        return Ok(Reply::Inspect {
            system: system.id().as_str().to_owned(),
            issuer: STANDARD.encode(checked.issuer_der()),
        });
    }
    if approved != checked.issuer_der() {
        return Err(Error::Rejected);
    }
    let age = checked.asserts_age();
    drop(checked);

    let pinned = Pinned::check(&system.circuit_artifact().compressed, archive.to_vec())
        .map_err(|_| Error::Circuit)?;
    let backend = V2::load(system, pinned).map_err(|_| Error::Circuit)?;
    let input = VerifyInput {
        query: &r.query,
        client_metadata: &r.metadata,
        session: &session,
        presentation,
        now,
        tolerance,
        trust_anchors: &[],
    };
    let verified = verify_for_issuer(&input, &backend, approved).map_err(|_| Error::Rejected)?;
    let statement = verified.statement();
    let mut pseudonyms = Map::new();
    // nym_auth 0.7, Function catalogue: an age assertion has no return handle.
    match (statement.system().age_only(), verified.results()) {
        (true, []) if age => {}
        (false, [(key, Cbor::Bytes(bytes))]) if bytes.len() == 32 => {
            pseudonyms.insert(
                key.as_str().to_owned(),
                Value::String(STANDARD.encode(bytes)),
            );
        }
        _ => return Err(Error::Rejected),
    }
    Ok(Reply::Verified {
        system: statement.system().id().as_str().to_owned(),
        time: statement.proof_time().unix(),
        req_set: verified.req_set().map(|index| index.as_u64()),
        age,
        pseudonyms,
    })
}

/// Inspect with empty DER and archive, or verify with an independently
/// authorized Document Signer DER leaf and compressed v2 archive. Returns
/// the JSON byte count, or -1 (rejection), -2 (session), -3 (circuit),
/// -4 (buffer or internal fault). Only a successful second call proves claims.
///
/// # Safety
/// Keep each nonempty input readable and immutable for the call, and provide
/// a disjoint writable output buffer of `cap` bytes. No pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn siros_nym_v2(
    req: *const u8,
    req_len: usize,
    token: *const u8,
    token_len: usize,
    der: *const u8,
    der_len: usize,
    archive: *const u8,
    archive_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let attempt = std::panic::catch_unwind(|| {
        let read = |ptr: *const u8, len: usize| {
            if len == 0 {
                Ok(&[][..])
            } else if ptr.is_null() || len > 2 * 1024 * 1024 {
                Err(Error::Fault)
            } else {
                // SAFETY: caller guarantees the nonempty input for this call.
                Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
            }
        };
        let reply = run(
            read(req, req_len)?,
            read(token, token_len)?,
            read(der, der_len)?,
            read(archive, archive_len)?,
        )?;
        let data = serde_json::to_vec(&reply).map_err(|_| Error::Fault)?;
        if out.is_null() || cap < data.len() {
            return Err(Error::Fault);
        }
        let count = i32::try_from(data.len()).map_err(|_| Error::Fault)?;
        // SAFETY: the caller's output is disjoint and has sufficient capacity.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
        Ok(count)
    });
    attempt
        .unwrap_or(Err(Error::Fault))
        .unwrap_or_else(|e| e as i32)
}
