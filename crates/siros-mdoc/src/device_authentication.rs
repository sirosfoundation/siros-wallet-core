//! What the device signs and authenticates (ISO/IEC 18013-5 §8.3.2.1.2.2, §9.1.3.4):
//! DeviceNameSpacesBytes and DeviceAuthenticationBytes, and the Sig_structure over them.

use crate::stored::{DocType, SigStructure};
use crate::transcript::SessionTranscript;
use siros_explain::Explain;
use siros_openid4vp::cbor::cose::coset::{
    HeaderBuilder, ProtectedHeader, SignatureContext, iana, sig_structure_data,
};
use siros_openid4vp::cbor::{self, CborError, Composed, Item, Value, embedded};
use siros_openid4vp::json::{JsonError, Node};
use siros_openid4vp::plugins::MemberValue;

/// A device-signed data element: its identifier and its value.
pub(crate) struct Element<'a> {
    /// The data element identifier.
    pub(crate) name: &'a str,
    /// The value.
    pub(crate) value: ElementValue<'a>,
}

/// A data element's value as a CBOR data item.
pub(crate) enum ElementValue<'a> {
    /// A text string.
    Text(&'a str),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A JSON value, converted by RFC 8949 §6.2.
    Json(Node<'static>),
    /// A CBOR data item as a profile or a host module encoded it.
    Cbor(Value),
}

/// Why a member's value is no data element value.
#[derive(Debug, thiserror::Error, Explain)]
pub(crate) enum ValueError {
    /// The JSON text does not parse.
    #[error("a JSON member")]
    #[explain(id = "value.json")]
    Json(#[source] JsonError),
    /// The CBOR item does not decode.
    #[error("a CBOR member")]
    #[explain(id = "value.cbor")]
    Cbor(#[source] CborError),
}

impl<'a> ElementValue<'a> {
    /// The value of a member.
    pub(crate) fn of(value: &'a MemberValue) -> Result<Self, ValueError> {
        Ok(match value {
            MemberValue::Text(text) => Self::Text(text),
            MemberValue::Bytes(bytes) => Self::Bytes(bytes),
            MemberValue::Json(json) => Self::Json(
                Node::parse(json.as_str())
                    .map_err(ValueError::Json)?
                    .into_owned(),
            ),
            MemberValue::Cbor(item) => {
                Self::Cbor(cbor::decode(item.as_bytes()).map_err(ValueError::Cbor)?)
            }
        })
    }

    /// The data item.
    fn item(&self) -> Result<Value, CborError> {
        Ok(match self {
            Self::Text(text) => Value::Text((*text).to_owned()),
            Self::Bytes(bytes) => Value::Bytes(bytes.to_vec()),
            Self::Json(node) => cbor::of_json(node)?,
            Self::Cbor(item) => item.clone(),
        })
    }
}

/// `DeviceNameSpacesBytes = #6.24(bstr .cbor DeviceNameSpaces)`: the map's encoding, one data item
/// with distinct keys, kept as written so the Verifier rebuilds DeviceAuthentication over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNameSpaces {
    encoded: Vec<u8>,
}

impl DeviceNameSpaces {
    /// No element: `{}`.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            encoded: vec![0xa0],
        }
    }

    /// `{ * NameSpace => { + DataElementIdentifier => DataElementValue } }`, each name space with
    /// its elements in the order given; refused when a name space, an element or a key at any
    /// depth comes twice, which `Item::parse` of the encoding finds.
    pub(crate) fn of(namespaces: &[(&str, Vec<Element<'_>>)]) -> Result<Self, CborError> {
        let map = namespaces
            .iter()
            .map(|(namespace, elements)| {
                let items = elements
                    .iter()
                    .map(|element| {
                        Ok((Value::Text(element.name.to_owned()), element.value.item()?))
                    })
                    .collect::<Result<Vec<_>, CborError>>()?;
                Ok((Value::Text((*namespace).to_owned()), Value::Map(items)))
            })
            .collect::<Result<Vec<_>, CborError>>()?;
        let item = Item::parse(cbor::encode(&Value::Map(map))?)?;
        Ok(Self {
            encoded: item.as_bytes().to_vec(),
        })
    }

    /// The tagged byte string DeviceSigned and DeviceAuthentication hold.
    pub(crate) fn tagged(&self) -> Value {
        embedded(self.encoded.clone())
    }
}

/// DeviceAuthenticationBytes: `#6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript,
/// DocType, DeviceNameSpacesBytes])`, the detached payload of DeviceSignature and DeviceMac.
/// The transcript keeps its own encoding.
pub(crate) fn device_authentication_bytes(
    transcript: &SessionTranscript,
    doctype: &str,
    namespaces: &DeviceNameSpaces,
) -> Result<Vec<u8>, CborError> {
    let authentication = Composed::Array(vec![
        Composed::Value(Value::Text("DeviceAuthentication".to_owned())),
        Composed::Item(transcript.item()),
        Composed::Value(Value::Text(doctype.to_owned())),
        Composed::Value(namespaces.tagged()),
    ])
    .encode()?;
    cbor::encode(&embedded(authentication))
}

/// The `Sig_structure` an ES256 device key signs for DeviceAuthentication (ISO/IEC 18013-5
/// §9.1.3.6): RFC 9052 §4.4's `["Signature1", << {1: -7} >>, h'', DeviceAuthenticationBytes]`.
/// coset builds it, as it does for DeviceSignature, with §9's shortest heads.
///
/// # Errors
///
/// ciborium cannot write a text or a byte string.
pub fn device_signing_input(
    session_transcript: &SessionTranscript,
    doc_type: &DocType,
    name_spaces: &DeviceNameSpaces,
) -> Result<SigStructure, CborError> {
    let detached = device_authentication_bytes(session_transcript, doc_type.as_str(), name_spaces)?;
    let protected = ProtectedHeader {
        original_data: None,
        header: HeaderBuilder::new()
            .algorithm(iana::Algorithm::ES256)
            .build(),
    };
    Ok(SigStructure::new(sig_structure_data(
        SignatureContext::CoseSign1,
        protected,
        None,
        &[],
        &detached,
    )))
}
