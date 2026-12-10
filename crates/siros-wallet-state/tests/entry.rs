//! A credential entry a host builds from its own store (`CredentialEntry::of`), as `main`'s
//! consumers build it. The oracle is the wallet state's own reader: the same members, written as
//! Section 6.0 writes them, parse to the same entry. An empty identifier is an unknown one.

use serde_json::json;
use siros_wallet_state::{
    BatchId, ConfigurationId, CredentialEntry, CredentialId, InstanceId, IssuerIdentifier, KeyId,
    WalletState,
};

#[test]
fn a_store_built_entry_reads_as_the_parsed_one() {
    for (format, kid, issuer) in [
        ("dc+sd-jwt", "key-7", "https://issuer.example"),
        ("", "", ""),
    ] {
        let built = CredentialEntry::of(
            CredentialId::new(11),
            format.to_owned(),
            "eyJ".to_owned(),
            KeyId::known(kid.to_owned()),
            InstanceId::new(0),
            BatchId::new(7),
            IssuerIdentifier::known(issuer.to_owned()),
            ConfigurationId::known(String::new()),
            Vec::new(),
        );
        let state = WalletState::parse(
            &json!({
                "schemaVersion": 4,
                "credentials": [{"credentialId": 11, "format": format, "data": "eyJ",
                    "kid": kid, "instanceId": 0, "batchId": 7,
                    "credentialIssuerIdentifier": issuer, "credentialConfigurationId": ""}],
                "keypairs": [],
                "presentations": [],
            })
            .to_string(),
        )
        .unwrap_or_else(|_| panic!("{format:?}: the wallet state parses"));
        let [parsed] = state.credentials() else {
            panic!("one entry")
        };
        assert_eq!(built.credential_id(), parsed.credential_id());
        assert_eq!(built.format(), parsed.format(), "{format:?}");
        assert_eq!(built.data().as_str(), parsed.data().as_str());
        assert_eq!(built.key_id(), parsed.key_id(), "{kid:?}");
        assert_eq!(built.instance_id(), parsed.instance_id());
        assert_eq!(built.batch_id(), parsed.batch_id());
        assert_eq!(built.issuer(), parsed.issuer(), "{issuer:?}");
        assert_eq!(built.configuration_id(), parsed.configuration_id());
    }
}
