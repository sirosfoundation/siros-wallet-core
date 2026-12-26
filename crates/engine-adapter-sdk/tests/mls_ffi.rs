//! WMP MLS §§2–4 through the UniFFI surface used by the mobile wallets.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_adapter_sdk::mls::{MlsException, WmpMls};

const X25519: i64 = 1;

#[test]
fn a_member_can_read_group_messages_only_until_removed() {
    let alice = WmpMls::new("alice".into()).unwrap();
    let bob = WmpMls::new("bob".into()).unwrap();
    let group = alice.create_group(X25519).unwrap();
    assert_eq!(group.epoch, 0);
    let id = group.group_id;
    assert!(!URL_SAFE_NO_PAD.decode(&id).unwrap().is_empty());
    let info = alice.export_group_info(id.clone()).unwrap();
    assert!(!URL_SAFE_NO_PAD.decode(info).unwrap().is_empty());

    // The FFI exposes the RFC 9420 §5.2 reference to the package's wire bytes.
    let package = bob.generate_key_package(X25519).unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(&package.key_package).unwrap();
    assert_eq!(package.id, wmp_core::mls::key_package_ref(&bytes).unwrap());

    let add = alice.add_member(id.clone(), package.key_package).unwrap();
    assert!(!URL_SAFE_NO_PAD.decode(add.commit).unwrap().is_empty());
    let joined = bob.process_welcome(add.welcome).unwrap();
    assert_eq!(joined.group_id, id);
    assert_eq!(joined.epoch, group.epoch + 1);

    let message = b"hello from alice".to_vec();
    let sent = alice.encrypt(id.clone(), message.clone()).unwrap();
    assert_eq!(sent.epoch, joined.epoch);
    let received = bob.decrypt(id.clone(), sent.ciphertext.clone()).unwrap();
    assert_eq!(received.plaintext, message);
    assert_eq!(received.epoch, sent.epoch);
    assert!(alice.decrypt(id.clone(), sent.ciphertext).is_err());

    let removal = alice.remove_member(id.clone(), bob.identity()).unwrap();
    let epoch = bob.process_commit(id.clone(), removal).unwrap();
    assert_eq!(epoch, joined.epoch + 1);
    let later = alice.encrypt(id.clone(), message).unwrap();
    assert_eq!(later.epoch, epoch);
    assert!(bob.decrypt(id, later.ciphertext).is_err());
}

#[test]
fn unknown_group_operations_refuse() {
    let alice = WmpMls::new("alice".into()).unwrap();
    assert!(matches!(
        alice.encrypt("unknown".into(), vec![1]),
        Err(MlsException::Refused(_))
    ));
    assert!(matches!(
        alice.export_group_info("unknown".into()),
        Err(MlsException::Refused(_))
    ));
}
