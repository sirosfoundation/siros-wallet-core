//! What the pipeline reads of a PaSO entry: the metadata that renders it, and the outcome of its
//! rendering. siros-paso's property suite checks the renderings against View §2-4.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use siros_paso::Rendered;
use siros_paso::outcome::Outcome;

/// The claims of an ad-hoc metadata JWT.
pub fn jwt_claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).expect("a JWS payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
        .expect("the JWT's claims")
}

/// The metadata that renders an entry for a credential: the ad-hoc JWT's when the entry carries
/// one, else the credential's for the type (Proof Metadata §5.4; Core §7.4.2 step 2).
pub fn given(entry: &Value, document: &Value) -> Option<Value> {
    match entry.get("metadata").and_then(Value::as_str) {
        Some(jwt) => Some(jwt_claims(jwt)["metadata"].clone()),
        None => document["transaction_data_types"]
            .get(entry["type"].as_str().expect("type"))
            .cloned(),
    }
}

/// The tally name of a rendering's outcome.
pub fn tag(outcome: &Result<Rendered, Outcome>) -> String {
    match outcome {
        Ok(_) => "outcome TransactionView".to_owned(),
        Err(Outcome::Unsupported(rule)) => format!("outcome Unsupported [{}]", rule.clause()),
        Err(Outcome::NotCompatible(rule)) => format!("outcome NotCompatible [{}]", rule.clause()),
        Err(Outcome::Excluded(rule)) => format!("outcome Excluded [{}]", rule.clause()),
    }
}
