//! Issuer admission and verifier settings shared by both nym_auth paths.

use serde_json::Value;
use siros_mdoc::stored::StoredMdoc as Mdoc;
use siros_trust::{AdmittedIssuer, Certificate, IssuerChain, TrustStore, Unadmitted};
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::testing::NOW;
use siros_zkp_catalogues::verify::{Tolerance, VerifyInput};

pub fn admission(query: &Value, mdoc: &Mdoc, now: DateTime) -> Result<AdmittedIssuer, Unadmitted> {
    let x5chain = mdoc.issuer_auth().x5chain();
    let chain = IssuerChain::parse(
        x5chain.first().as_bytes(),
        x5chain
            .certificates()
            .skip(1)
            .map(siros_openid4vp::wallet::DerCertificate::as_bytes),
    )
    .unwrap();
    siros_zkp_catalogues::testing::read_query(query, |query| {
        AdmittedIssuer::resolve(
            query,
            Some(&chain),
            &TrustStore::parse("[]").unwrap(),
            siros_openid4vp::host::Timestamp(u64::try_from(now.unix()).unwrap()),
        )
    })
    .unwrap()
}

pub fn verify_input<'a>(
    query: &'a Value,
    metadata: &'a Value,
    trust_anchors: &'a [Certificate],
    presentation: &'a [u8],
    session: &'a siros_zkp_catalogues::presenter::Session,
) -> VerifyInput<'a> {
    VerifyInput {
        query,
        client_metadata: metadata,
        session,
        presentation,
        now: DateTime::from_unix(NOW + 5).unwrap(),
        tolerance: Tolerance::seconds(60, 600),
        trust_anchors,
    }
}
