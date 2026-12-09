//! The rules of SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-19) over a stored SD-JWT.

use serde_json::Value;
use siros_codec::date::DateTime;
use siros_codec::key::{KeyFault, KeyMember, KeyMemberFault, PublicKey};
use siros_dcql::{CryptographicBinding, Vct};
use siros_sdjwt::{Claim, ClaimValue, Element, Object, SdJwt};

use crate::error::{
    ClaimFault, Coordinate, CoordinateFault, CredentialError, HolderKeyError, RegisteredClaim,
};
use crate::usable::Validity;

/// An SD-JWT VC: an SD-JWT with a string `vct`, its registered claims permanently disclosed.
pub(crate) struct SdJwtVc {
    sd_jwt: SdJwt,
    vct: Vct,
    holder_key: Option<PublicKey>,
    validity: Validity,
}

impl SdJwtVc {
    /// The SD-JWT VC of the compact form `data`.
    pub(crate) fn read(data: &str) -> Result<Self, CredentialError> {
        let sd_jwt = SdJwt::parse(data)?;
        let claims = sd_jwt.claims();
        if let Some(claim) = RegisteredClaim::ALL
            .into_iter()
            .find(|claim| claims.get(claim.name()).is_some_and(disclosed))
        {
            return Err(CredentialError::SelectivelyDisclosed(claim));
        }
        let vct = match claims.get("vct").map(Claim::value) {
            Some(ClaimValue::String(vct)) => Vct::new(vct),
            Some(_) => return Err(CredentialError::Vct(ClaimFault::WrongType)),
            None => return Err(CredentialError::Vct(ClaimFault::Absent)),
        };
        let holder_key = match claims.get("cnf").map(Claim::value) {
            None => None,
            Some(ClaimValue::Object(cnf)) => {
                Some(cnf_jwk(cnf).map_err(CredentialError::HolderKey)?)
            }
            Some(_) => return Err(CredentialError::Cnf),
        };
        let validity = Validity::new(
            numeric_date(claims.get("nbf"), RegisteredClaim::Nbf)?,
            numeric_date(claims.get("exp"), RegisteredClaim::Exp)?,
        );
        Ok(Self {
            sd_jwt,
            vct,
            holder_key,
            validity,
        })
    }

    pub(crate) fn sd_jwt(&self) -> &SdJwt {
        &self.sd_jwt
    }

    pub(crate) fn vct(&self) -> &Vct {
        &self.vct
    }

    /// Whether `cnf` names a holder key: the KB-JWT must be secured by that key (Section
    /// 2.2.2.3).
    pub(crate) fn binding(&self) -> CryptographicBinding {
        match self.holder_key {
            Some(_) => CryptographicBinding::Bound,
            None => CryptographicBinding::Unbound,
        }
    }

    pub(crate) fn validity(&self) -> Validity {
        self.validity
    }

    /// The key of `cnf.jwk` (RFC 7800, Section 3.2); `None` without `cnf`.
    pub(crate) fn holder_key(&self) -> Option<&PublicKey> {
        self.holder_key.as_ref()
    }
}

/// The key of `cnf`'s `jwk`: an EC key (RFC 7518, Section 6.2.1), an OKP key (RFC 8037,
/// Section 2) or an AKP key (RFC 9964, Section 3) — read by the one JWK reader of the
/// codec's key module, over the claims' JSON value of the `jwk`.
fn cnf_jwk(cnf: &Object) -> Result<PublicKey, HolderKeyError> {
    let jwk = match cnf.get("jwk").map(Claim::value) {
        Some(ClaimValue::Object(jwk)) => jwk,
        _ => return Err(HolderKeyError::Jwk),
    };
    PublicKey::from_jwk(&json_value(jwk)).map_err(holder_key_fault)
}

/// The holder-key refusal of the JWK reader's fault.
fn holder_key_fault(fault: KeyFault) -> HolderKeyError {
    match fault {
        KeyFault::KeyType => HolderKeyError::KeyType,
        KeyFault::Curve => HolderKeyError::Curve,
        KeyFault::Algorithm => HolderKeyError::Algorithm,
        KeyFault::Member(member, fault) => HolderKeyError::Coordinate(
            match member {
                KeyMember::X => Coordinate::X,
                KeyMember::Y => Coordinate::Y,
                KeyMember::Pub => Coordinate::Pub,
            },
            match fault {
                KeyMemberFault::Absent => CoordinateFault::NotString,
                KeyMemberFault::Base64(e) => CoordinateFault::Base64(e),
                KeyMemberFault::Length(len) => CoordinateFault::Length(len),
            },
        ),
    }
}

/// The JSON value of the claims' `object`: every member its disclosures revealed, at its
/// name.
fn json_value(object: &Object) -> Value {
    let mut members: Vec<(String, Value)> = Vec::with_capacity(object.members().len());
    for (name, claim) in object.members() {
        // A repeated name keeps its first member, as `Object::get` reads it.
        if members.iter().any(|(held, _)| held == name) {
            continue;
        }
        members.push((name.to_owned(), json_claim(claim.value())));
    }
    Value::Object(serde_json::Map::from_iter(members))
}

/// The JSON value of one processed claim (SD-JWT VC, Section 9.1.2: an array keeps its
/// issued positions — an element the credential kept back has no value, and reads as
/// `null`).
fn json_claim(value: &ClaimValue) -> Value {
    match value {
        ClaimValue::Null => Value::Null,
        ClaimValue::Bool(b) => Value::Bool(*b),
        ClaimValue::Number(number) => Value::Number(number.clone()),
        ClaimValue::String(text) => Value::String(text.clone()),
        ClaimValue::Array(elements) => Value::Array(
            elements
                .iter()
                .map(|element| match element {
                    Element::Present(claim) => json_claim(claim.value()),
                    Element::Withheld => Value::Null,
                })
                .collect(),
        ),
        ClaimValue::Object(object) => json_value(object),
    }
}

/// Whether a disclosure reveals `claim` or one of its sub-claims.
fn disclosed(claim: &Claim) -> bool {
    claim.disclosure().is_some()
        || match claim.value() {
            ClaimValue::Object(object) => object.members().any(|(_, member)| disclosed(member)),
            ClaimValue::Array(elements) => elements.iter().any(|element| match element {
                Element::Present(member) => disclosed(member),
                Element::Withheld => false,
            }),
            _ => false,
        }
}

/// The NumericDate claim `claim`, named `name` (RFC 7519, Section 2).
///
/// A fractional NumericDate rounds up to the next second. For whole seconds `now`, `now ≥ t`
/// and `now ≥ ⌈t⌉` agree, and so do `now < t` and `now < ⌈t⌉`.
fn numeric_date(
    claim: Option<&Claim>,
    name: RegisteredClaim,
) -> Result<Option<DateTime>, CredentialError> {
    let Some(claim) = claim else {
        return Ok(None);
    };
    let ClaimValue::Number(number) = claim.value() else {
        return Err(CredentialError::NumericDate(name));
    };
    let seconds = match number.as_i64() {
        Some(seconds) => Some(seconds),
        None => number
            .as_f64()
            .map(f64::ceil)
            .filter(|s| (DateTime::MIN_UNIX as f64..=DateTime::MAX_UNIX as f64).contains(s))
            // Within the range above, the conversion is exact.
            .map(|s| s as i64),
    };
    seconds
        .and_then(DateTime::from_unix)
        .map(Some)
        .ok_or(CredentialError::NumericDate(name))
}
