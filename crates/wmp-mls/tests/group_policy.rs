//! Group credential policy and participant binding (wmp-mls §2.2, §3.3).
//!
//! OpenMLS is the cryptographic oracle: every commit in these tests is a real
//! signed commit from an independent member provider. The security property is
//! that policy and identity mismatches leave the receiving group's epoch
//! unchanged; a matching add advances to exactly the committing member's
//! epoch. The X.509 fixtures are OpenSSL-generated certificates whose SAN URI
//! independently encodes the expected WMP DID.

use std::collections::BTreeMap;

use wmp_core::context::{RequestContext, SessionAccess};
use wmp_core::error::ERR_MLS_ERROR;
use wmp_core::mls::{
    GroupAddParams, GroupCreateParams, MlsHandler as _, MlsProvider as _,
    CIPHER_SUITE_X25519_AES128_GCM, CREDENTIAL_TYPE_BASIC, CREDENTIAL_TYPE_X509,
};
use wmp_core::types::Metadata;
use wmp_mls::{EngineMlsHandler, OpenMlsProvider};

const SUITE: i64 = CIPHER_SUITE_X25519_AES128_GCM;
const CREATOR_DID: &str = "did:key:z6MkCreator";
const ADDED_DID: &str = "did:key:z6MkAdded";

fn x509_provider(identity: &str, cert: &[u8], key: &[u8]) -> OpenMlsProvider {
    OpenMlsProvider::for_identity_with_certificate_and_key(
        identity,
        Some(vec![cert.to_vec()]),
        Some(key.to_vec()),
    )
    .expect("OpenSSL fixture key imports")
}

fn certificate_providers() -> (OpenMlsProvider, OpenMlsProvider) {
    (
        x509_provider(
            CREATOR_DID,
            include_bytes!("policy-fixtures/creator-cert.der"),
            include_bytes!("policy-fixtures/creator-key.der"),
        ),
        x509_provider(
            ADDED_DID,
            include_bytes!("policy-fixtures/added-cert.der"),
            include_bytes!("policy-fixtures/added-key.der"),
        ),
    )
}

#[test]
fn locally_generated_adds_enforce_credential_policy_and_participant_binding() {
    let (creator, added) = certificate_providers();
    let (group, _) = creator
        .create_group_with_policy(
            SUITE,
            "",
            &[],
            &[CREDENTIAL_TYPE_X509.to_owned()],
            &["did".to_owned()],
        )
        .expect("SAN-bound X.509 creator satisfies the policy");

    let basic = OpenMlsProvider::for_identity("did:key:z6MkBasic").expect("basic provider");
    let package = basic.generate_key_package(SUITE).expect("Basic package");
    let refused = creator
        .add_member_for_participant(&group, "did:key:z6MkBasic", &package.key_package)
        .expect_err("Basic is outside the X.509-only policy");
    assert_eq!(refused.to_rpc().code, ERR_MLS_ERROR);
    assert_eq!(creator.group_epoch(&group).expect("group remains"), 0);

    let package = added.generate_key_package(SUITE).expect("X.509 package");
    let wrong_participant = creator
        .add_member_for_participant(&group, "did:key:z6MkSomeoneElse", &package.key_package)
        .expect_err("the SAN DID must equal the authorized participant");
    assert_eq!(wrong_participant.to_rpc().code, ERR_MLS_ERROR);
    assert_eq!(creator.group_epoch(&group).expect("group remains"), 0);

    let (_commit, welcome) = creator
        .add_member_for_participant(&group, ADDED_DID, &package.key_package)
        .expect("the SAN-bound participant satisfies the policy");
    assert_eq!(creator.group_epoch(&group).expect("add merged"), 1);
    let (joined, epoch) = added.process_welcome(&welcome).expect("added member joins");
    assert_eq!(joined, group);
    assert_eq!(epoch, 1);
}

fn in_process() -> RequestContext {
    RequestContext {
        session_access: SessionAccess::TrustedInProcess,
        ..RequestContext::default()
    }
}

fn create_params(group: &str) -> GroupCreateParams {
    GroupCreateParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: "ses-policy".to_owned(),
            ..Metadata::default()
        },
        group_id: group.to_owned(),
        cipher_suite: SUITE,
        accepted_credential_types: vec![CREDENTIAL_TYPE_BASIC.to_owned()],
        accepted_identity_schemes: vec!["did".to_owned()],
        group_info: String::new(),
        welcomes: BTreeMap::new(),
    }
}

#[test]
fn incoming_commits_enforce_policy_and_actual_added_participant_before_merge() {
    let creator = OpenMlsProvider::for_identity(CREATOR_DID).expect("creator provider");
    let handler = EngineMlsHandler::new(creator);
    // A valid base64url GroupId, chosen by the test rather than derived from
    // the implementation's random source.
    let group = "cG9saWN5LWdyb3Vw";
    handler
        .group_create(&in_process(), &create_params(group))
        .expect("restricted group creates");

    let member = OpenMlsProvider::for_identity("did:key:z6MkMember").expect("member provider");
    let package = member.generate_key_package(SUITE).expect("member package");
    let (_commit, welcome) = handler
        .provider()
        .add_member_for_participant(group, "did:key:z6MkMember", &package.key_package)
        .expect("member add satisfies policy");
    member.process_welcome(&welcome).expect("member joins");
    assert_eq!(
        handler
            .provider()
            .group_epoch(group)
            .expect("creator epoch"),
        1
    );

    // The joined provider has no out-of-band policy list, so it can stage this
    // cryptographically valid Basic/opaque add. The receiving handler is where
    // the persisted DID-only policy must refuse it. OpenMLS's independent
    // epoch is the oracle that the commit itself was real.
    let outsider = OpenMlsProvider::for_identity("opaque-outsider").expect("outsider provider");
    let package = outsider
        .generate_key_package(SUITE)
        .expect("outsider package");
    let (commit, _welcome) = member
        .add_member(group, &package.key_package)
        .expect("member stages a cryptographically valid add");
    let refused = handler
        .group_add(
            &in_process(),
            &GroupAddParams {
                wmp: create_params(group).wmp,
                participant: "opaque-outsider".to_owned(),
                commit,
                welcome: String::new(),
            },
        )
        .expect_err("DID-only group refuses an opaque participant commit");
    assert_eq!(refused.to_rpc().code, ERR_MLS_ERROR);
    assert_eq!(
        handler
            .provider()
            .group_epoch(group)
            .expect("unmerged epoch"),
        1,
        "a refused commit cannot advance group state"
    );

    let added = OpenMlsProvider::for_identity(ADDED_DID).expect("added provider");
    let package = added.generate_key_package(SUITE).expect("added package");
    let (commit, _welcome) = member
        .add_member(group, &package.key_package)
        .expect("member stages the DID add");
    let params = |participant: &str, commit: &str| GroupAddParams {
        wmp: create_params(group).wmp,
        participant: participant.to_owned(),
        commit: commit.to_owned(),
        welcome: String::new(),
    };
    let mismatch = handler
        .group_add(
            &in_process(),
            &params("did:key:z6MkNotTheAddedCredential", &commit),
        )
        .expect_err("the announcement must match the actual added credential");
    assert_eq!(mismatch.to_rpc().code, ERR_MLS_ERROR);
    assert_eq!(
        handler
            .provider()
            .group_epoch(group)
            .expect("unmerged epoch"),
        1
    );

    assert_eq!(
        member.group_epoch(group).expect("committer epoch"),
        3,
        "OpenMLS accepted both of the committing member's real adds, while the policy-gated receiver stayed at epoch 1"
    );
}
