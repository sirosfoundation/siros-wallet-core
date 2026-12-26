//! Native authentication evidence and the user's decision on a held error.

use std::num::NonZeroU32;

use engine_ports as port;

/// The authentication requested after disclosure review.
#[derive(uniffi::Record)]
pub struct AuthenticationRequirement {
    /// Identifies the presentation awaiting authentication.
    pub flow_id: String,
    /// The minimum assurance the core requires.
    pub strength: AuthenticationStrength,
}

/// PSD2 Art. 4(30) and TS12 §3.6.
#[derive(uniffi::Enum)]
pub enum AuthenticationStrength {
    /// The wallet's usual unlock.
    Presence,
    /// Factors from two different PSD2 categories.
    Strong,
}

impl From<port::AuthenticationParams> for AuthenticationRequirement {
    fn from(params: port::AuthenticationParams) -> Self {
        Self {
            flow_id: params.flow_id,
            strength: match params.need {
                port::AuthenticationStrength::Presence => AuthenticationStrength::Presence,
                port::AuthenticationStrength::Strong => AuthenticationStrength::Strong,
            },
        }
    }
}

/// A successful authentication. Return a decline for cancellation or failure.
#[derive(uniffi::Record)]
pub struct AuthenticationEvidence {
    /// Unix time in seconds when authentication completed.
    pub completed_at: u64,
    /// The first factor actually used.
    pub factor: AuthenticationFactor,
    /// Any additional factors, in order.
    #[uniffi(default = [])]
    pub additional_factors: Vec<AuthenticationFactor>,
}

// UniFFI needs local types for the port's fieldless enums.
macro_rules! factor_detail {
    ($name:ident, $description:literal, { $($variant:ident => $meaning:literal),+ $(,)? }) => {
        #[doc = $description]
        #[derive(uniffi::Enum)]
        pub enum $name {
            $(#[doc = $meaning] $variant),+
        }

        impl From<$name> for port::$name {
            fn from(value: $name) -> Self {
                match value { $($name::$variant => Self::$variant),+ }
            }
        }
    };
}

factor_detail!(KeyHolder, "Where the holder key resides.", {
    RemoteWscd => "Remote WSCD.",
    LocalExternalWscd => "External WSCD connected to the device.",
    LocalInternalWscd => "Internal WSCD.",
    LocalNativeWscd => "Native platform WSCD.",
    Software => "Software key.",
});
factor_detail!(InherenceModality, "What the biometric sensor observed.", {
    Fingerprint => "Fingerprint.",
    Face => "Face.",
    Iris => "Iris.",
    Unknown => "Modality undisclosed.",
});
factor_detail!(InherenceIsolation, "Where biometric comparison took place.", {
    Hardware => "Trusted execution environment or secure element.",
    None => "Operating system.",
    Unreported => "Isolation undisclosed.",
});
factor_detail!(AttackDetectionReport, "Presentation attack detection (ISO/IEC 30107-1).", {
    Present => "Detection available.",
    Absent => "Detection unavailable.",
    Unreported => "Detection capability undisclosed.",
});

/// What the authenticator reports. Never supply the PIN, passphrase or biometric data.
#[derive(uniffi::Enum)]
pub enum AuthenticationFactor {
    /// PIN with its positive digit count, if reported.
    Pin {
        /// Number of digits.
        digits: Option<u32>,
    },
    /// Passphrase with its positive character count, if reported.
    Passphrase {
        /// Number of characters.
        characters: Option<u32>,
    },
    /// Unlock pattern.
    Pattern,
    /// A knowledge factor whose method the device did not disclose.
    OtherKnowledge,
    /// Possession of a key.
    Possession {
        /// Where the key resides.
        holder: KeyHolder,
    },
    /// Biometric verification.
    Inherence {
        /// What was compared.
        modality: InherenceModality,
        /// Whether the sensor is external to this device.
        external_sensor: bool,
        /// Where comparison ran.
        isolation: InherenceIsolation,
        /// Upper bound of one false accept in this many attempts, if reported.
        false_accepts_one_in: Option<u32>,
        /// Presentation attack detection (ISO/IEC 30107-1).
        attack_detection: AttackDetectionReport,
    },
}

impl TryFrom<AuthenticationEvidence> for port::AuthenticationResult {
    type Error = port::HostError;

    fn try_from(evidence: AuthenticationEvidence) -> Result<Self, Self::Error> {
        let factors = std::iter::once(evidence.factor)
            .chain(evidence.additional_factors)
            .map(port::AuthenticationFactor::try_from)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            completed_at: evidence.completed_at,
            factors,
        })
    }
}

impl TryFrom<AuthenticationFactor> for port::AuthenticationFactor {
    type Error = port::HostError;

    fn try_from(factor: AuthenticationFactor) -> Result<Self, Self::Error> {
        use port::KnowledgeMethod;
        let positive = |value: Option<u32>| {
            value.map(NonZeroU32::try_from).transpose().map_err(|_| {
                port::HostError::Cannot("authentication count must be positive".into())
            })
        };
        Ok(match factor {
            AuthenticationFactor::Pin { digits } => Self::Knowledge {
                method: KnowledgeMethod::Pin,
                length: positive(digits)?,
            },
            AuthenticationFactor::Passphrase { characters } => Self::Knowledge {
                method: KnowledgeMethod::Passphrase,
                length: positive(characters)?,
            },
            AuthenticationFactor::Pattern => Self::Knowledge {
                method: KnowledgeMethod::Pattern,
                length: None,
            },
            AuthenticationFactor::OtherKnowledge => Self::Knowledge {
                method: KnowledgeMethod::Unknown,
                length: None,
            },
            AuthenticationFactor::Possession { holder } => Self::Possession {
                holder: holder.into(),
            },
            AuthenticationFactor::Inherence {
                modality,
                external_sensor,
                isolation,
                false_accepts_one_in,
                attack_detection,
            } => Self::Inherence {
                modality: modality.into(),
                external_sensor,
                isolation: isolation.into(),
                false_accepts_one_in: positive(false_accepts_one_in)?,
                attack_detection: attack_detection.into(),
            },
        })
    }
}

/// Ask the user before releasing an error (OpenID4VP §15.4.1 and §15.9.2).
#[derive(uniffi::Record)]
pub struct HeldError {
    /// Identifies the presentation awaiting a decision.
    pub flow_id: String,
    /// The OpenID4VP §8.5 error code.
    pub error: String,
    /// Where the response will go if released.
    pub recipient: ErrorRecipient,
}

/// Distinguish an authenticated verifier from an unverified redirect (RFC 9700 §4.11.2).
#[derive(uniffi::Enum)]
pub enum ErrorRecipient {
    /// The invoking page, through the Digital Credentials API.
    DcApi,
    /// A response URI vouched for by the trust decision.
    Verifier {
        /// Host of the response URI.
        host: String,
    },
    /// A response URI supplied by an unauthenticated request.
    Unverified {
        /// Host of the unverified response URI.
        host: String,
    },
}

impl From<port::ActParams> for HeldError {
    fn from(params: port::ActParams) -> Self {
        Self {
            flow_id: params.flow_id,
            error: params.error,
            recipient: match params.recipient {
                port::Recipient::DcApi => ErrorRecipient::DcApi,
                port::Recipient::Verifier { host } => ErrorRecipient::Verifier { host },
                port::Recipient::Unverified { host } => ErrorRecipient::Unverified { host },
            },
        }
    }
}

/// The user's explicit choice on a held error.
#[derive(uniffi::Enum)]
pub enum ErrorAction {
    /// Release the response.
    Send,
    /// End the flow without a response.
    Dismiss,
}

impl From<ErrorAction> for port::ActResult {
    fn from(action: ErrorAction) -> Self {
        Self {
            act: match action {
                ErrorAction::Send => port::Act::Return,
                ErrorAction::Dismiss => port::Act::Dismiss,
            },
        }
    }
}
