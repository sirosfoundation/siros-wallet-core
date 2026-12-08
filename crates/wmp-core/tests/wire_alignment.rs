// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The wire shapes of the freshly merged spec changes (PRs #57, #59,
//! #61, #62 on the wmp repo, 2026-12-04): the acknowledgment's
//! `rejected` status and `reason` member (core §5.3), the session
//! create's mutual-auth `nonce` and the result's `auth` (core §4.4.5),
//! the challenge-signature payload the responder signs (core §4.4.3),
//! the `-31022` Group not found code (core §3.8), the `mls_key_packages`
//! resolve type (mls §2.3), and the `decryption_failed` delivery reason
//! (evidence §4.2.1). The referee is the spec's own text: the examples
//! and tables these members come from.

use serde_json::json;
use wmp_core::error::{RpcError, ERR_GROUP_NOT_FOUND};
use wmp_core::evidence::{
    EvidenceEventReason, EVIDENCE_DELIVERY_FAILED, EVIDENCE_REASON_DECRYPTION_FAILED,
};
use wmp_core::methods::{
    ChallengeSignaturePayload, MessageAckParams, ResponderAuth, SessionCreateParams, ACK_FAILED,
    ACK_PROCESSED, ACK_READ, ACK_RECEIVED, ACK_REJECTED, RESOLVE_TYPE_MLS_KEY_PACKAGES,
};

/// Core §5.3: the five acknowledgment statuses, in the spec's order —
/// `received`, `read`, `processed`, `failed`, `rejected`.
#[test]
fn the_acknowledgment_statuses_match_the_spec_table() {
    assert_eq!(ACK_RECEIVED, "received");
    assert_eq!(ACK_READ, "read");
    assert_eq!(ACK_PROCESSED, "processed");
    assert_eq!(ACK_FAILED, "failed");
    assert_eq!(ACK_REJECTED, "rejected");
}

/// Core §5.3 (PR #62): a `failed` acknowledgment MAY carry `reason`,
/// an object with the fields of `event_reason` (evidence §4.2.1) — the
/// wire round-trip, and the reason absent on a `received` one.
#[test]
fn a_failed_acknowledgment_carries_the_event_reason_fields() {
    let wire = json!({
        "wmp": {"version": "0.1", "session_id": "ses-a1b2c3d4", "sender": "x509:san:dns:bob.example.com"},
        "message_ids": ["msg-550e8400"],
        "status": "failed",
        "reason": {
            "code": "decryption_failed",
            "text": "Recipient could not decrypt the message",
            "details": {"delivery_event": "delivery_failed"}
        }
    });
    let ack: MessageAckParams = serde_json::from_value(wire.clone()).expect("the ack parses");
    assert_eq!(ack.status, ACK_FAILED);
    let reason = ack
        .reason
        .clone()
        .expect("the failed ack carries the reason");
    assert_eq!(reason.code, EVIDENCE_REASON_DECRYPTION_FAILED);
    assert_eq!(reason.text, "Recipient could not decrypt the message");
    // The round-trip: the member and its fields survive.
    let back = serde_json::to_value(&ack).expect("the ack serializes");
    assert_eq!(back["reason"], wire["reason"]);

    // A `received` acknowledgment carries no reason.
    let plain = json!({
        "wmp": {"version": "0.1", "session_id": "ses-a1b2c3d4"},
        "message_ids": ["msg-550e8400"],
        "status": "received"
    });
    let ack: MessageAckParams = serde_json::from_value(plain).expect("the ack parses");
    assert!(ack.reason.is_none());
}

/// Core §4.4.5 (PR #61): the initiator MAY include a `nonce` in the
/// create params; the responder's result MAY carry its own `auth` — the
/// chain and the signature over that nonce.
#[test]
fn the_session_create_carries_the_mutual_authentication_nonce() {
    let params: SessionCreateParams = serde_json::from_value(json!({
        "wmp": {"version": "0.1", "sender": "x509:san:dns:alice.example.com"},
        "nonce": "n-9f8e7d6c"
    }))
    .expect("the create params parse");
    assert_eq!(params.nonce.as_deref(), Some("n-9f8e7d6c"));

    // Without one: absent, not null (the wire stays clean).
    let plain: SessionCreateParams = serde_json::from_value(json!({
        "wmp": {"version": "0.1"}
    }))
    .expect("the create params parse");
    assert!(plain.nonce.is_none());
    let encoded = serde_json::to_value(&plain).expect("the params serialize");
    assert!(
        encoded.get("nonce").is_none(),
        "absent stays absent: {encoded}"
    );

    // The responder's auth in the result (§4.4.5's example shape).
    let auth = ResponderAuth {
        r#type: "x5c".to_owned(),
        x5c: vec!["MIIB...".to_owned()],
        signature: "eyJ...".to_owned(),
        challenge: "n-9f8e7d6c".to_owned(),
    };
    let wire = serde_json::to_value(&auth).expect("the auth serializes");
    assert_eq!(wire["type"], "x5c");
    assert_eq!(wire["challenge"], "n-9f8e7d6c");
    let back: ResponderAuth = serde_json::from_value(wire).expect("the auth parses");
    assert_eq!(back.signature, "eyJ...");
}

/// Core §4.4.3 (PR #61): the signature covers the RFC 8785 form of the
/// §4.4.3 example object. The expected bytes come from Python, whose
/// sorted compact output equals RFC 8785 for ASCII strings:
///
/// ```text
/// python3 -c 'import json; print(json.dumps({"challenge":"ch-9f8e7d6c",
///   "session_id":"ses-a1b2c3d4","sender":"x509:san:dns:alice.example.com",
///   "timestamp":"2026-04-29T10:15:31Z"}, sort_keys=True, separators=(",",":")))'
/// ```
#[test]
fn the_challenge_signature_payload_is_its_rfc_8785_form() {
    let payload = ChallengeSignaturePayload {
        challenge: "ch-9f8e7d6c".to_owned(),
        session_id: "ses-a1b2c3d4".to_owned(),
        sender: "x509:san:dns:alice.example.com".to_owned(),
        timestamp: "2026-04-29T10:15:31Z".to_owned(),
    };
    let bytes = payload.canonical_bytes().expect("the payload encodes");
    let text = String::from_utf8(bytes).expect("the payload is UTF-8");
    assert_eq!(
        text,
        r#"{"challenge":"ch-9f8e7d6c","sender":"x509:san:dns:alice.example.com","session_id":"ses-a1b2c3d4","timestamp":"2026-04-29T10:15:31Z"}"#
    );
}

/// Core §3.8 (PR #57): the `-31022` Group not found code and its
/// message, exactly as the spec's table reads.
#[test]
fn the_group_not_found_code_matches_the_spec_table() {
    assert_eq!(ERR_GROUP_NOT_FOUND, -31022);
    let error = RpcError::code(ERR_GROUP_NOT_FOUND);
    assert_eq!(error.message, "Group not found");
}

/// Mls §2.3 (PR #59) and evidence §4.2.1 (PR #62): the in-band
/// KeyPackage resolve type, and the decryption failure reason of a
/// failed delivery.
#[test]
fn the_resolve_type_and_the_delivery_reason_match_the_spec() {
    assert_eq!(RESOLVE_TYPE_MLS_KEY_PACKAGES, "mls_key_packages");
    assert_eq!(EVIDENCE_REASON_DECRYPTION_FAILED, "decryption_failed");
    // The reason belongs to the delivery-failed event (evidence §4.2.1's
    // row: `decryption_failed` | `delivery_failed`).
    assert_eq!(EVIDENCE_DELIVERY_FAILED, "delivery_failed");
    let reason = EvidenceEventReason {
        code: EVIDENCE_REASON_DECRYPTION_FAILED.to_owned(),
        text: "Recipient could not decrypt the message".to_owned(),
        details: None,
    };
    let wire = serde_json::to_value(&reason).expect("the reason serializes");
    assert_eq!(wire["code"], "decryption_failed");
}
