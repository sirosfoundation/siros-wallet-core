//! The GroupInfo export (spec §3.1's `wmp.mls.group.create` param) and the
//! creator's advertised credential capabilities (spec §2.3's
//! `accepted_credential_types` — RFC 9420 valn0104): found live at the
//! Cleverbase interop (2026-11-24), where a peer's X.509-credential
//! KeyPackage was refused ("Credentials are not acceptable") and their
//! group create demanded the `group_info` member the provider never
//! minted.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use wmp_core::mls::MlsProvider;
use wmp_mls::OpenMlsProvider;

#[test]
fn the_group_info_exports_and_parses() {
    let provider = OpenMlsProvider::for_identity("wallet-a").expect("the provider");
    let (group_id, _welcomes) = provider.create_group(0x0001, "", &[]).expect("the group");
    let info = provider.export_group_info(&group_id).expect("the export");

    // The wire: base64url of an MlsMessageOut wrapping the GroupInfo —
    // parse it back at the same entry point the peer's resolve served.
    let bytes = URL_SAFE_NO_PAD.decode(&info).expect("unpadded base64url");
    assert!(!bytes.is_empty(), "the export carries bytes");
    assert!(
        info.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "base64url, unpadded"
    );
    // The MlsMessage envelope's wire_type discriminant: 4 = GroupInfo
    // (the same wire table the KeyPackage's 5 came from).
    assert_eq!(&bytes[..2], &[0x00, 0x01], "the version");
    assert_eq!(bytes[2], 0x00, "the discriminant's high byte");
    assert_eq!(bytes[3], 0x04, "wire_type 4: GroupInfo");

    // An unknown group refuses like every other group-keyed call: -31022
    // (wmp-core §3.8's Group not found — spec PR #57 minted the code for
    // exactly this case; the generic -31004 was "the only fit" before).
    let refused = provider
        .export_group_info("no-such-group")
        .expect_err("an unknown group refuses");
    assert_eq!(refused.to_rpc().code, wmp_core::error::ERR_GROUP_NOT_FOUND);
}
