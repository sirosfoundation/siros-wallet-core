//! `DeviceSigned` elements and the data the device key signs (ISO/IEC 18013-5, 8.3.2.1.2.2 and
//! 9.1.3).

use rustc_hash::FxHashMap;
use siros_codec::cbor::Value;
use siros_codec::signature::SignatureAlgorithm;
use siros_dcql::DocType;

use crate::error::DisclosureError;
use crate::key_authorizations::KeyAuthorizations;
use crate::names::{ElementIdentifier, NameSpace};
use crate::signature::{SessionTranscript, SigStructure};

/// The protected header of a `COSE_Sign1` by `algorithm`: `{1: alg}` (RFC 9052, Section 3.1),
/// `{1: -7}` for ES256 and `{1: -35}` for ES384.
pub(crate) fn protected_header(algorithm: SignatureAlgorithm) -> Vec<u8> {
    let alg = algorithm.cose_value();
    let alg = match u64::try_from(alg) {
        Ok(unsigned) => Value::Unsigned(unsigned),
        Err(_) => Value::Negative(alg.unsigned_abs() - 1),
    };
    Value::Map(vec![(Value::Unsigned(1), alg)]).encode()
}

/// A data element the device key signs in `DeviceSigned`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSignedElement {
    /// The namespace.
    pub name_space: NameSpace,
    /// The element identifier.
    pub identifier: ElementIdentifier,
    /// The element value.
    pub value: Value,
}

/// `DeviceNameSpacesBytes = #6.24(bstr .cbor {* NameSpace => {+ DataElementIdentifier =>
/// DataElementValue}})`, encoded once for the signing input and the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNameSpaces {
    encoded: Vec<u8>,
}

impl DeviceNameSpaces {
    /// No element.
    #[must_use]
    pub fn empty() -> Self {
        Self::of(Value::Map(Vec::new()))
    }

    /// `elements`, each one `authorizations` authorize and each once.
    pub(crate) fn authorized(
        authorizations: &KeyAuthorizations,
        elements: Vec<DeviceSignedElement>,
    ) -> Result<Self, DisclosureError> {
        let mut by_name_space: FxHashMap<NameSpace, Vec<(Value, Value)>> = FxHashMap::default();
        for element in elements {
            if !authorizations.authorizes(&element.name_space, &element.identifier) {
                return Err(DisclosureError::Unauthorized);
            }
            let items = by_name_space.entry(element.name_space).or_default();
            let identifier = Value::text(element.identifier.as_str());
            if items.iter().any(|(id, _)| *id == identifier) {
                return Err(DisclosureError::RepeatedDeviceElement);
            }
            items.push((identifier, element.value));
        }
        let map = by_name_space
            .into_iter()
            .map(|(name_space, items)| (Value::text(name_space.as_str()), Value::Map(items)))
            .collect();
        Ok(Self::of(Value::Map(map)))
    }

    fn of(name_spaces: Value) -> Self {
        let bytes = Value::Tag(24, Box::new(Value::Bytes(name_spaces.encode())));
        Self {
            encoded: bytes.encode(),
        }
    }

    /// The encoded `DeviceNameSpacesBytes`.
    pub(crate) fn as_cbor(&self) -> &[u8] {
        &self.encoded
    }
}

/// The COSE `Sig_structure` the device key signs by `algorithm` for `deviceSignature`, whose
/// payload is detached (ISO/IEC 18013-5, 9.1.3.4 and 9.1.3.6):
///
/// ```text
/// DeviceAuthenticationBytes = #6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript,
///                                               DocType, DeviceNameSpacesBytes])
/// Sig_structure = ["Signature1", protected, h'', DeviceAuthenticationBytes]
/// ```
///
/// with `protected` the header `{1: alg}`: `h'A10126'` for ES256, `h'A1013822'` for ES384.
#[must_use]
pub fn device_signing_input(
    session_transcript: &SessionTranscript,
    doc_type: &DocType,
    name_spaces: &DeviceNameSpaces,
    algorithm: SignatureAlgorithm,
) -> SigStructure {
    let authentication = Value::Array(vec![
        Value::text("DeviceAuthentication"),
        Value::Encoded(session_transcript.as_bytes().to_vec()),
        Value::text(doc_type.as_str()),
        Value::Encoded(name_spaces.as_cbor().to_vec()),
    ]);
    let bytes = Value::Tag(24, Box::new(Value::Bytes(authentication.encode())));
    SigStructure::new(
        Value::Array(vec![
            Value::text("Signature1"),
            Value::Bytes(protected_header(algorithm)),
            Value::Bytes(Vec::new()),
            Value::Bytes(bytes.encode()),
        ])
        .encode(),
    )
}
