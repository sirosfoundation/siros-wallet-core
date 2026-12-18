//! The registration: an issued SD-JWT read (S1, S2) and held as the `dc+sd-jwt` document, its view
//! built from the processed claims, with the credential's validity. The wallet checks the
//! Issuer-signed JWT's signature with x5c key resolution before it registers (HAIP §6.1.1).

use std::borrow::Cow;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use siros_openid4vp::claims::kit::{IssuedMetadata, IssuedShape, merge_metadata};
use siros_openid4vp::ids::CredentialType;
use siros_openid4vp::jose::typ_names;
use siros_openid4vp::json::{self, JsonError, Node};
use siros_openid4vp::known_object;
use siros_openid4vp::request::Curve;
use siros_openid4vp::wallet::{DocumentBytes, Holder, ViewBytes};

use crate::alg::SigningAlg;
use crate::error::{
    HolderKeyFault, JwkCoordinate, PermanentClaim, RegistrationError, ValidityClaim,
};
use crate::sd_jwt::{JwtType, SdJwt};
use crate::tree::{ClaimValue, Element, IssuedClaim, Object};

/// The key of the document a registration holds: the Credential Format Identifier (OpenID4VP 1.0
/// B.3).
pub const DOCUMENT: &str = "dc+sd-jwt";

/// An Issuer-signed JWT's `typ` that registers, compared as RFC 7515 §4.1.9 says
/// ([`siros_openid4vp::jose::typ_names`]).
///
/// SD-JWT VC -28 §2.2.1 (§3.2.1 of -14) states: "The typ value MUST use dc+sd-jwt." Draft -18
/// §2.2.1 adds that the draft "used vc+sd-jwt as the value of the typ header from its inception in
/// July 2023 until November 2024". Its note continues: "both vc+sd-jwt and dc+sd-jwt should be
/// accepted as the value of the typ header for a reasonable transitional period." Draft -19
/// removed the note. The wallet keeps it by the owner's decision (design, decision 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdJwtVcTyp {
    /// `dc+sd-jwt`.
    Dc,
    /// `vc+sd-jwt`, the legacy value.
    LegacyVc,
}

impl SdJwtVcTyp {
    /// The `typ` value as SD-JWT VC writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dc => "dc+sd-jwt",
            Self::LegacyVc => "vc+sd-jwt",
        }
    }

    /// The value the header's `typ` names; `None` for another media type, and for no `typ`.
    fn of(typ: Option<JwtType<'_>>) -> Option<Self> {
        let typ = typ?;
        [Self::Dc, Self::LegacyVc]
            .into_iter()
            .find(|value| typ_names(typ.as_str(), value.as_str()))
    }
}

/// The members of an OpenID4VCI display entry that SD-JWT VC §8.1.1 holds under
/// `rendering.simple`.
const SIMPLE_RENDERING: [&str; 4] = ["logo", "background_color", "text_color", "background_image"];

/// What the wallet resolved beside the issued SD-JWT.
#[derive(Debug, Clone, Default)]
pub struct Resolved<'a> {
    /// The effective Type Metadata of the credential's type ([`crate::type_metadata`]); `None`
    /// when its issuer publishes none.
    pub metadata: Option<json::Object<'a>>,
    /// OpenID4VCI display fields override effective Type Metadata per locale (design §10.3).
    pub issued: IssuedMetadata<'a>,
    /// Each type the credential's type extends, nearest first (§6.4).
    pub extends: Vec<CredentialType<'a>>,
    /// The curve of the issuer's key: RFC 7518 §3.4 and RFC 9864 fix it for each JWS algorithm but
    /// `EdDSA`, whose key the wallet's x5c resolution read.
    pub issuer_curve: Option<Curve<'a>>,
}

impl Resolved<'_> {
    /// The view's `metadata` after [`merge_metadata`] combines response, configuration
    /// and effective Type Metadata. Empty when none are supplied.
    ///
    /// # Errors
    ///
    /// [`RegistrationError::Metadata`]: the merge's rule they break.
    pub fn view_metadata(&self) -> Result<json::Object<'static>, RegistrationError> {
        Ok(merge_metadata::<TypeMetadataShape>(
            self.metadata.as_ref(),
            &self.issued,
        )?)
    }
}

/// OpenID4VCI's display metadata in SD-JWT VC's shape (§8.1.1.1, §8.2).
struct TypeMetadataShape;

impl IssuedShape for TypeMetadataShape {
    const LABEL: &'static str = crate::LABEL;

    fn entry(entry: &Node<'static>) -> Result<Node<'static>, JsonError> {
        let members = entry.as_object().map_or(&[][..], json::Object::members);
        let (simple, rest): (Vec<_>, Vec<_>) = members
            .iter()
            .map(|member| (member.name.clone(), member.value.clone()))
            .partition(|(name, _)| SIMPLE_RENDERING.contains(&name.as_ref()));
        if simple.is_empty() {
            return Ok(entry.clone());
        }
        let simple = Node::object([(Cow::Borrowed("simple"), Node::object(simple)?)])?;
        Node::object(
            rest.into_iter()
                .chain([(Cow::Borrowed("rendering"), simple)]),
        )
    }
}

/// An issued SD-JWT as the registration holds it: the view, and the document phase 2 presents
/// from.
#[derive(Clone, PartialEq, Eq)]
pub struct Registered {
    view: Vec<u8>,
    document: Vec<u8>,
    holder: Holder,
    typ: SdJwtVcTyp,
}

/// The view and compact SD-JWT contain private claims (K1/R-G6).
impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered").finish_non_exhaustive()
    }
}

/// The processed view and facts extracted while registering a credential.
pub struct RegistrationView<'a> {
    /// The credential view consumed by the matcher.
    pub view: Node<'static>,
    /// The holder's signing key, when the credential is bound.
    pub key: Option<BindingKey<'a>>,
    /// The issuer's `nbf` in Unix seconds, including fractional seconds.
    pub not_before: Option<f64>,
    /// The issuer's `exp` in Unix seconds, including fractional seconds.
    pub not_after: Option<f64>,
    /// The media type of the Issuer-signed JWT.
    pub typ: SdJwtVcTyp,
}

/// The signing algorithm and issuer-designated JWK for key binding.
pub struct BindingKey<'a> {
    /// The JWS algorithm the credential requests.
    pub algorithm: &'a str,
    curve: Option<&'a str>,
    jwk: &'a Object,
}

impl BindingKey<'_> {
    /// The processed `cnf.jwk`, for verification by the host.
    #[must_use]
    pub fn jwk(&self) -> Node<'static> {
        self.jwk.node()
    }
}

impl RegistrationView<'_> {
    /// Whether this credential requires key binding.
    #[must_use]
    pub fn holder(&self) -> Holder {
        if self.key.is_some() {
            Holder::Bound
        } else {
            Holder::Unbound
        }
    }
}

impl SdJwt {
    /// Register an already parsed SD-JWT. A host that needs the issuer chain can read
    /// it from the same credential, keeping the original compact document intact.
    ///
    /// # Errors
    ///
    /// [`RegistrationError`] if the credential breaks SD-JWT VC's registration rules.
    pub fn registration(
        &self,
        resolved: &Resolved<'_>,
    ) -> Result<RegistrationView<'_>, RegistrationError> {
        let typ = SdJwtVcTyp::of(self.typ()).ok_or(RegistrationError::Typ)?;
        if let Some(claim) = PermanentClaim::ALL
            .into_iter()
            .find(|claim| self.claims().get(claim.name()).is_some_and(disclosed))
        {
            return Err(RegistrationError::SelectivelyDisclosed { claim });
        }
        let claims = self.claims();
        let kind = string(claims.get("vct")).ok_or(RegistrationError::Vct)?;
        let metadata = resolved.view_metadata()?;
        let issuer = match claims.get("iss") {
            None => None,
            Some(iss) => Some(string(Some(iss)).ok_or(RegistrationError::Iss)?),
        };
        let curve = issuer_curve(self.signing_alg(), resolved.issuer_curve)?;
        let key = holder_key(claims)?;
        let (nbf, not_before) = date(claims, ValidityClaim::Nbf)?.unzip();
        let (exp, not_after) = date(claims, ValidityClaim::Exp)?.unzip();
        let validity = (nbf.is_some() || exp.is_some()).then(|| {
            Node::Object(known_object! {
                "not_before" => nbf,
                "not_after" => exp,
            })
        });
        let extends = (!resolved.extends.is_empty()).then(|| {
            Node::Array(
                resolved
                    .extends
                    .iter()
                    .map(|kind| text(kind.as_str()))
                    .collect(),
            )
        });
        let view = Node::Object(known_object! {
            "type" => Some(text(kind)),
            "metadata" => Some(Node::Object(metadata)),
            "values" => Some(self.values()),
            "issuer" => issuer.map(text),
            "alg" => Some(text(self.signing_alg().as_str())),
            "curve" => curve.map(|curve| text(curve.as_str())),
            "key_alg" => key.as_ref().map(|key| text(key.algorithm)),
            "key_curve" => key.as_ref().and_then(|key| key.curve).map(text),
            "extends" => extends,
            "validity" => validity,
            "issuer_display" => resolved.issued.issuer_display_member()?,
        });
        Ok(RegistrationView {
            view,
            key,
            not_before,
            not_after,
            typ,
        })
    }
}

impl Registered {
    /// The registration of the compact SD-JWT `issued`.
    ///
    /// # Errors
    ///
    /// [`RegistrationError`]: the text is no issued SD-JWT (S1), it breaks SD-JWT VC's rules, or its
    /// claims make no view.
    pub fn of(issued: &str, resolved: &Resolved<'_>) -> Result<Self, RegistrationError> {
        let sd_jwt = SdJwt::parse(issued)?;
        let registration = sd_jwt.registration(resolved)?;
        Ok(Self {
            view: registration.view.json_compact().to_string().into_bytes(),
            document: issued.as_bytes().to_vec(),
            holder: registration.holder(),
            typ: registration.typ,
        })
    }

    /// The view: `{"type", "metadata", "values", "issuer"?, "alg", "curve"?, "key_alg"?,
    /// "key_curve"?, "extends"?, "validity"?, "issuer_display"?}`.
    #[must_use]
    pub fn view(&self) -> ViewBytes<'_> {
        ViewBytes::new(&self.view)
    }

    /// The document, under [`DOCUMENT`].
    #[must_use]
    pub fn document(&self) -> DocumentBytes<'_> {
        DocumentBytes::new(&self.document)
    }

    /// The credential's `Facts::holder`: `cnf` binds it to a key. Phase 2 refuses a credential
    /// whose facts say otherwise.
    #[must_use]
    pub fn holder(&self) -> Holder {
        self.holder
    }

    /// The Issuer-signed JWT's `typ`.
    #[must_use]
    pub fn typ(&self) -> SdJwtVcTyp {
        self.typ
    }
}

/// Whether a disclosure reveals `claim` or one of its sub-claims.
fn disclosed(claim: &IssuedClaim) -> bool {
    claim.disclosure().is_some()
        || match claim.value() {
            ClaimValue::Object(object) => object.members().any(|(_, member)| disclosed(member)),
            ClaimValue::Array(elements) => elements.iter().any(|element| match element {
                Element::Present(member) => disclosed(member),
                Element::Withheld(_) => false,
            }),
            _ => false,
        }
}

fn text(value: &str) -> Node<'static> {
    Node::String(Cow::Owned(value.to_owned()))
}

fn string(claim: Option<&IssuedClaim>) -> Option<&str> {
    match claim?.value() {
        ClaimValue::String(text) => Some(text),
        _ => None,
    }
}

/// The curve the JWS algorithm fixes (RFC 7518 §3.4; RFC 8812 §3.1; RFC 9864 §2.2).
fn fixed_curve(alg: &str) -> Option<&'static str> {
    match alg {
        "ES256" => Some("P-256"),
        "ES384" => Some("P-384"),
        "ES512" => Some("P-521"),
        "ES256K" => Some("secp256k1"),
        "Ed25519" => Some("Ed25519"),
        "Ed448" => Some("Ed448"),
        _ => None,
    }
}

/// The curve of the issuer's key: the one its algorithm fixes, else the one the wallet resolved.
fn issuer_curve<'a>(
    alg: &SigningAlg,
    resolved: Option<Curve<'a>>,
) -> Result<Option<Curve<'a>>, RegistrationError> {
    match (fixed_curve(alg.as_str()).and_then(Curve::new), resolved) {
        (Some(fixed), Some(curve)) if fixed != curve => Err(RegistrationError::IssuerCurve {
            alg: alg.clone(),
            curve: curve.into(),
        }),
        (Some(fixed), _) => Ok(Some(fixed)),
        (None, curve) => Ok(curve),
    }
}

/// What a holder key's curve fixes of its JWK: its `kty`, its coordinates and their size, and its
/// JWS algorithm (RFC 7518 §3.4, §6.2.1.2; RFC 8037 §2, §3.1; RFC 8812 §3.1).
struct KeyShape {
    kty: &'static str,
    coordinates: &'static [JwkCoordinate],
    size: usize,
    alg: &'static str,
}

impl KeyShape {
    /// The shape of a key on `curve`; `None` for a curve that signs under no JWS algorithm.
    fn of(curve: &str) -> Option<Self> {
        let elliptic = |size, alg| Self {
            kty: "EC",
            coordinates: &[JwkCoordinate::X, JwkCoordinate::Y],
            size,
            alg,
        };
        let edwards = |size| Self {
            kty: "OKP",
            coordinates: &[JwkCoordinate::X],
            size,
            alg: "EdDSA",
        };
        match curve {
            "P-256" => Some(elliptic(32, "ES256")),
            "P-384" => Some(elliptic(48, "ES384")),
            "P-521" => Some(elliptic(66, "ES512")),
            "secp256k1" => Some(elliptic(32, "ES256K")),
            "Ed25519" => Some(edwards(32)),
            "Ed448" => Some(edwards(57)),
            _ => None,
        }
    }

    /// Whether `value` is the base64url of a coordinate.
    fn holds(&self, value: Option<&str>) -> bool {
        value
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .is_some_and(|bytes| bytes.len() == self.size)
    }
}

/// `cnf.jwk`'s algorithm and curve (RFC 7800 §3.1, §3.2): its `alg`, else its curve's; `None`
/// without a `cnf`. No other confirmation method names a key the Key Binding JWT's signature
/// answers to (SD-JWT VC §3.2.2.2). An AKP key names its algorithm and no curve
/// ([`akp_algorithm`]).
fn holder_key(claims: &Object) -> Result<Option<BindingKey<'_>>, HolderKeyFault> {
    let Some(cnf) = claims.get("cnf") else {
        return Ok(None);
    };
    let ClaimValue::Object(cnf) = cnf.value() else {
        return Err(HolderKeyFault::Cnf);
    };
    let jwk = cnf.get("jwk").ok_or(HolderKeyFault::Cnf)?;
    let ClaimValue::Object(jwk) = jwk.value() else {
        return Err(HolderKeyFault::Jwk);
    };
    if string(jwk.get("kty")) == Some("AKP") {
        return Ok(Some(BindingKey {
            algorithm: akp_algorithm(jwk)?,
            curve: None,
            jwk,
        }));
    }
    let curve = string(jwk.get("crv")).ok_or(HolderKeyFault::Curve)?;
    let shape = KeyShape::of(curve).ok_or(HolderKeyFault::Curve)?;
    if string(jwk.get("kty")) != Some(shape.kty) {
        return Err(HolderKeyFault::KeyType);
    }
    if let Some(name) = shape
        .coordinates
        .iter()
        .find(|coordinate| !shape.holds(string(jwk.get(coordinate.name()))))
    {
        return Err(HolderKeyFault::Coordinate { coordinate: *name });
    }
    let alg = match jwk.get("alg") {
        None => shape.alg,
        Some(alg) => string(Some(alg))
            .filter(|alg| *alg == shape.alg || fixed_curve(alg) == Some(curve))
            .ok_or(HolderKeyFault::Alg)?,
    };
    Ok(Some(BindingKey {
        algorithm: alg,
        curve: Some(curve),
        jwk,
    }))
}

/// An AKP key's algorithm (RFC 9964 §3): its required `alg`, an ML-DSA parameter set, whose public
/// key `pub` is base64url of the size RFC 9964 §5's Table 1 gives the set.
fn akp_algorithm(jwk: &Object) -> Result<&str, HolderKeyFault> {
    let alg = string(jwk.get("alg")).ok_or(HolderKeyFault::Alg)?;
    let size = match alg {
        "ML-DSA-44" => 1312,
        "ML-DSA-65" => 1952,
        "ML-DSA-87" => 2592,
        _ => return Err(HolderKeyFault::Alg),
    };
    let public = string(jwk.get("pub")).and_then(|text| URL_SAFE_NO_PAD.decode(text).ok());
    if public.is_none_or(|bytes| bytes.len() != size) {
        return Err(HolderKeyFault::Coordinate {
            coordinate: JwkCoordinate::Pub,
        });
    }
    Ok(alg)
}

/// Preserve the issuer's NumericDate spelling in the view while the host
/// compares the finite value in seconds (RFC 7519 §2).
fn date(
    claims: &Object,
    claim: ValidityClaim,
) -> Result<Option<(Node<'static>, f64)>, RegistrationError> {
    let Some(value) = claims.get(claim.name()) else {
        return Ok(None);
    };
    if let ClaimValue::Number(number) = value.value()
        && let Some(seconds) = number.to_double().filter(|n| n.is_finite())
    {
        return Ok(Some((Node::Number(number.clone()), seconds)));
    }
    Err(RegistrationError::Validity { claim })
}
