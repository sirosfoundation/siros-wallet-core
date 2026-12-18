//! Invitations: the nonce, the `wmp://` and HTTPS URIs, RFC 3339 expiry and
//! the nonce store.

use wmp_core::invitation::{
    new_invitation, parse_invitation_json, parse_invitation_uri, Invitation, InvitationError,
    InvitationStore, MemoryInvitationStore, ReserveOutcome,
};
use wmp_core::sessionservice::EntropyFn;

fn entropy() -> EntropyFn {
    // A counter, not a fixed pattern: each mint a distinct nonce — the
    // store keeps its records now (§2.4's tombstone), so two mints of
    // the same pattern would collide where the delete-on-consume once
    // hid it.
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    std::sync::Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((n + 1) >> (i % 8)) as u8;
        }
        true
    })
}

/// An invitation that expires at `expires_at`.
fn expiring(expires_at: &str) -> Invitation {
    Invitation {
        expires_at: Some(expires_at.to_owned()),
        ..Invitation::default()
    }
}

#[test]
fn an_unreadable_or_unrepresentable_expiry_cannot_extend_a_nonce() {
    for invalid in [
        "2030-02-29T00:00:00Z",
        "2030-01-01T24:61:00Z",
        "2030-01-01T00:00:00junkZ",
    ] {
        assert!(expiring(invalid).is_expired(0));
    }
    assert!(matches!(
        new_invitation("provider", "sender", 1, i64::MAX, &entropy()),
        Err(InvitationError::Expiry)
    ));
    assert!(matches!(
        new_invitation("provider", "sender", 1, 253_402_300_799, &entropy()),
        Err(InvitationError::Expiry)
    ));
}

#[test]
fn nonce_round_trips_through_the_uri() {
    let inv = new_invitation(
        "x509:san:dns:example.com",
        "alice",
        600,
        1_730_000_000,
        &entropy(),
    )
    .expect("invitation");
    assert!(inv.nonce.starts_with("inv-"));
    let uri = inv.uri().expect("uri");
    assert!(uri.starts_with("wmp://invite?data="));
    let back = parse_invitation_uri(&uri).expect("parse");
    assert_eq!(back.nonce, inv.nonce);
    assert_eq!(back.provider, inv.provider);
    assert_eq!(back.sender, inv.sender);
}

/// wmp-invitation §2.3 steps 1–3: the signing payload is the JCS form
/// (RFC 8785 §3.2.3 sorts members by UTF-16 code units, at every
/// depth) of the invitation minus `signature`. The referee is the
/// §2.2 example: its exact canonical bytes, `capabilities` first
/// (the example displays it eighth) and its members sorted inside.
#[test]
fn the_signing_payload_is_the_jcs_form_of_the_spec_example() {
    let wire = serde_json::json!({
        "provider": "x509:san:dns:wallet.example.com",
        "sender": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "nonce": "inv-7f3a9b2c4e5d6f1a",
        "relay": "wss://wallet.example.com/wmp",
        "purpose": "session",
        "label": "Alice's Wallet",
        "capabilities": {
            "messaging": {"max_size": 65536},
            "flows": {"max_concurrent": 5}
        },
        "expires_at": "2026-05-29T14:30:00Z",
        "signature": "eyJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2hhWGdCWkR2b3REa0w1MjU3ZmFpenRpR2lDMlF0S0xHcGJubkVHdGEyZG9LI3o2TWtoYVhnQlpEdm90RGtMNTI1N2ZhaXp0aUdpQzJRdEtMR3Bibm5FR3RhMmRvSyJ9..SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    });
    let invitation =
        parse_invitation_json(wire.to_string().as_bytes()).expect("the example parses");
    let bytes = invitation.signing_payload().expect("the payload encodes");
    let text = String::from_utf8(bytes).expect("the payload is UTF-8");
    assert_eq!(
        text,
        "{\"capabilities\":{\"flows\":{\"max_concurrent\":5},\
         \"messaging\":{\"max_size\":65536}},\
         \"expires_at\":\"2026-05-29T14:30:00Z\",\
         \"label\":\"Alice's Wallet\",\
         \"nonce\":\"inv-7f3a9b2c4e5d6f1a\",\
         \"provider\":\"x509:san:dns:wallet.example.com\",\
         \"purpose\":\"session\",\
         \"relay\":\"wss://wallet.example.com/wmp\",\
         \"sender\":\"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\"}",
        "the signing payload is RFC 8785 §3.2.3's member order"
    );
}

#[test]
fn https_fallback_needs_a_domain() {
    let inv = Invitation {
        provider: "did:key:z6Mk".to_owned(),
        ..Invitation::default()
    };
    assert!(matches!(inv.https_uri(), Err(InvitationError::NoDomain(_))));
    let inv = Invitation {
        provider: "x509:san:dns:example.com".to_owned(),
        ..Invitation::default()
    };
    let uri = inv.https_uri().expect("uri");
    assert!(uri.starts_with("https://example.com/wmp/invite#"));
    assert!(parse_invitation_uri(&uri).is_ok());
}

#[test]
fn expiry_reads_rfc3339_and_refuses_the_unreadable() {
    let inv = expiring("2024-05-01T00:00:00Z");
    // 2024-05-01T00:00:00Z is 1714521600.
    assert!(inv.is_expired(1_714_521_601));
    assert!(!inv.is_expired(1_714_521_599));
    let unreadable = expiring("tomorrow");
    assert!(unreadable.is_expired(0));
    let unbounded = Invitation::default();
    assert!(!unbounded.is_expired(1_000_000_000));
}

/// The nonce lifecycle wmp-invitation §2.4 and §5.2 define: the
/// reserve/consume/release settlement — a reservation holds the nonce
/// for exactly one create, the consume is a tombstone kept until
/// `expires_at` (so a replay is told from an unknown nonce), and a
/// rule-3 release returns the nonce to available; past `expires_at` the
/// tombstone answers as an unknown nonce, and the sweep removes both
/// kinds of expired record.
#[test]
fn the_nonce_store_reserves_consumes_releases_and_cleans_up() {
    let entropy = entropy();
    let store = MemoryInvitationStore::new();
    let inv = new_invitation("p", "s", 60, 1_730_000_000, &entropy).expect("invitation");
    store.put(1_730_000_000, &inv.nonce, &inv).expect("put");
    assert!(
        store.put(1_730_000_000, &inv.nonce, &inv).is_err(),
        "a mint never overwrites a stored nonce (§2.4's uniqueness)"
    );

    // A live nonce reserves, answering its invitation (§4.2 Step 6 item
    // 3): the create that holds it may proceed.
    match store
        .reserve(1_730_000_010, &inv.nonce)
        .expect("the store answers")
    {
        ReserveOutcome::Valid(reserved) => assert_eq!(reserved.nonce, inv.nonce),
        other => panic!("a live nonce is valid, not {other:?}"),
    }

    // Exactly one create proceeds (§8.3): a concurrent reserve of the
    // held nonce is refused as reserved, not consumed — the answer names
    // its own state.
    assert!(matches!(
        store
            .reserve(1_730_000_010, &inv.nonce)
            .expect("the store answers"),
        ReserveOutcome::Reserved
    ));

    // The spend (§5.2 rules 1 and 2): the reservation's consume
    // tombstones the nonce.
    store.consume(&inv.nonce).expect("the consume is recorded");

    // The replay before `expires_at`: the tombstone answers consumed —
    // §5.2's three-way refusal distinguishes it from an unknown nonce.
    assert!(matches!(
        store
            .reserve(1_730_000_010, &inv.nonce)
            .expect("the store answers"),
        ReserveOutcome::Consumed
    ));

    // Past `expires_at` the tombstone is answered as an unknown nonce
    // (§2.4: after the expiry the nonce MAY be removed).
    assert!(matches!(
        store
            .reserve(1_730_000_100, &inv.nonce)
            .expect("the store answers"),
        ReserveOutcome::Unknown
    ));

    // Rule 3 (§5.2): a released reservation returns its nonce to
    // available — valid again until `expires_at`.
    let released = new_invitation("p", "s", 60, 1_730_000_000, &entropy).expect("invitation");
    store
        .put(1_730_000_000, &released.nonce, &released)
        .expect("put");
    assert!(matches!(
        store
            .reserve(1_730_000_010, &released.nonce)
            .expect("the store answers"),
        ReserveOutcome::Valid(_)
    ));
    store.release(&released.nonce);
    assert!(matches!(
        store
            .reserve(1_730_000_010, &released.nonce)
            .expect("the store answers"),
        ReserveOutcome::Valid(_)
    ));

    // A release never un-consumes a tombstone (§5.2): the spent nonce
    // stays consumed whatever a release says about it.
    store.release(&inv.nonce);
    assert!(matches!(
        store
            .reserve(1_730_000_010, &inv.nonce)
            .expect("the store answers"),
        ReserveOutcome::Consumed
    ));

    // An expired record no create consumed answers expired (§5.2), and
    // the sweep removes it together with the spent tombstones.
    let expired = new_invitation("p", "s", 1, 1_730_000_000, &entropy).expect("invitation");
    store
        .put(1_730_000_000, &expired.nonce, &expired)
        .expect("put");
    assert!(matches!(
        store
            .reserve(1_730_000_100, &expired.nonce)
            .expect("the store answers"),
        ReserveOutcome::Expired
    ));
    // The expired record left with its own reserve (the memory store
    // cleans a never-consumed nonce at expiry, §2.4); the sweep takes
    // the two expired tombstones.
    assert_eq!(
        store.cleanup(1_730_000_100).expect("cleanup"),
        2,
        "the two expired tombstones go"
    );
}

/// An expiry read as `t` is expired exactly from `t + 1` on; an unreadable
/// one is expired at every instant, `i64::MIN` included.
#[test]
fn rfc3339_conversions_agree() {
    // 2024-05-01T00:00:00Z reads as 1714521600.
    let may_first = expiring("2024-05-01T00:00:00Z");
    assert!(!may_first.is_expired(1_714_521_600));
    assert!(may_first.is_expired(1_714_521_601));
    // 1970-01-01T00:00:00Z reads as 0.
    let epoch = expiring("1970-01-01T00:00:00Z");
    assert!(!epoch.is_expired(0));
    assert!(epoch.is_expired(1));
    // 1714521600 writes as 2024-05-01T00:00:00Z.
    let written = new_invitation("p", "s", 0, 1_714_521_600, &entropy()).expect("invitation");
    assert_eq!(written.expires_at.as_deref(), Some("2024-05-01T00:00:00Z"));
    // A date without a time does not read.
    assert!(expiring("2024-05-01").is_expired(i64::MIN));
}

/// Issue #77's regression guard (the 2026-11-20 live finding): the session
/// create params' `invitation_nonce` — a plain `String` — MUST accept an
/// explicit JSON null. A client whose codec encodes defaults (kotlinx
/// `encodeDefaults = true`, the Kotlin SDK's codec) names the member on
/// EVERY create, null when no invitation rides it; the plain-String
/// decode refused the whole params ("Session creation failed: Invalid
/// params", every login — the v0.2.34 GDC engine). Null is the empty
/// nonce: no invitation, the same as the member's absence — 26d5b6b's
/// drop-in parity rule, applied to the one member that predated it.
#[test]
fn the_create_params_accept_an_explicit_null_invitation_nonce() {
    // The params' wire shape: a null invitation_nonce decodes; the empty
    // nonce is "no invitation".
    let raw = br#"{
        "wmp": { "version": "0.1", "session_id": "ses-1" },
        "invitation_nonce": null
    }"#;
    let params: wmp_core::methods::SessionCreateParams =
        serde_json::from_slice(raw).expect("a null invitation_nonce decodes (the empty nonce)");
    assert!(
        params.invitation_nonce.is_empty(),
        "null is the empty nonce"
    );
    // The absent member is the same.
    let absent: wmp_core::methods::SessionCreateParams =
        serde_json::from_slice(br#"{"wmp": {"version": "0.1"}}"#)
            .expect("an absent invitation_nonce decodes");
    assert!(absent.invitation_nonce.is_empty());
    // A carried nonce round-trips.
    let carried: wmp_core::methods::SessionCreateParams =
        serde_json::from_slice(br#"{"wmp": {"version": "0.1"}, "invitation_nonce": "inv-1"}"#)
            .expect("a carried invitation_nonce decodes");
    assert_eq!(carried.invitation_nonce, "inv-1");
}
