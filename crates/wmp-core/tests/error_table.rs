//! The error table of WMP Core §3.8 (spec #91), enforced against this
//! crate's constants: every WMP-range code the spec defines, with its
//! fixed message — and nothing else. `-31021` is reserved: assigned to
//! no meaning, held by no constant, answered by no message.

use wmp_core::error::{
    error_message, ERR_ASSURANCE_LEVEL_UNSUPPORTED, ERR_CAPABILITY_NOT_SUPPORTED, ERR_CODE_MAX,
    ERR_CODE_MIN, ERR_CONSIGNMENT_MODE_UNSUPPORTED, ERR_DELEGATION_INVALID,
    ERR_ENCRYPTION_REQUIRED, ERR_EVIDENCE_REQUIRED, ERR_FLOW_ERROR, ERR_GROUP_NOT_FOUND,
    ERR_IDENTITY_ASSERTION_INVALID, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_ISSUER_NOT_ENTITLED, ERR_METHOD_NOT_FOUND, ERR_MLS_ERROR, ERR_NOT_AUTHORIZED,
    ERR_PARSE_ERROR, ERR_PARTICIPANT_NOT_FOUND, ERR_PLAINTEXT_HASH_MISMATCH,
    ERR_POLICY_UNSUPPORTED, ERR_QUEUE_FULL, ERR_RATE_LIMITED, ERR_SESSION_EXPIRED,
    ERR_SESSION_NOT_FOUND, ERR_SIGNATURE_INVALID, ERR_TIMESTAMP_INVALID, ERR_VERSION_NOT_SUPPORTED,
    RESERVED_ERROR_CODE,
};

/// The error table of WMP Core §3.8 (spec #91): every code the base
/// protocol and the `wmp` profile define, with the spec's message.
/// `-31021` is reserved and deliberately absent.
const SPEC_TABLE: &[(i32, &str)] = &[
    (-32700, "Parse error"),
    (-32600, "Invalid Request"),
    (-32601, "Method not found"),
    (-32602, "Invalid params"),
    (-32603, "Internal error"),
    (-31000, "Session not found"),
    (-31001, "Session expired"),
    (-31002, "Not authorized"),
    (-31003, "Encryption required"),
    (-31004, "MLS error"),
    (-31005, "Capability not supported"),
    (-31006, "Flow error"),
    (-31007, "Rate limited"),
    (-31008, "Participant not found"),
    (-31009, "Evidence required"),
    (-31010, "Signature invalid"),
    (-31011, "Timestamp invalid"),
    (-31012, "Identity assertion invalid"),
    (-31013, "Version not supported"),
    (-31014, "Queue full"),
    (-31015, "Delegation invalid"),
    (-31016, "Consignment mode unsupported"),
    (-31017, "Assurance level unsupported"),
    (-31018, "Policy unsupported"),
    (-31019, "Plaintext hash mismatch"),
    (-31020, "Issuer not entitled"),
    (-31022, "Group not found"),
];

/// Every WMP-range error constant this crate defines, by name — Rust
/// constants cannot be reflected on, so the test walks this inventory.
const WMP_ERROR_CONSTANTS: &[(&str, i32)] = &[
    ("ERR_SESSION_NOT_FOUND", ERR_SESSION_NOT_FOUND),
    ("ERR_SESSION_EXPIRED", ERR_SESSION_EXPIRED),
    ("ERR_NOT_AUTHORIZED", ERR_NOT_AUTHORIZED),
    ("ERR_ENCRYPTION_REQUIRED", ERR_ENCRYPTION_REQUIRED),
    ("ERR_MLS_ERROR", ERR_MLS_ERROR),
    ("ERR_CAPABILITY_NOT_SUPPORTED", ERR_CAPABILITY_NOT_SUPPORTED),
    ("ERR_FLOW_ERROR", ERR_FLOW_ERROR),
    ("ERR_RATE_LIMITED", ERR_RATE_LIMITED),
    ("ERR_PARTICIPANT_NOT_FOUND", ERR_PARTICIPANT_NOT_FOUND),
    ("ERR_EVIDENCE_REQUIRED", ERR_EVIDENCE_REQUIRED),
    ("ERR_SIGNATURE_INVALID", ERR_SIGNATURE_INVALID),
    ("ERR_TIMESTAMP_INVALID", ERR_TIMESTAMP_INVALID),
    (
        "ERR_IDENTITY_ASSERTION_INVALID",
        ERR_IDENTITY_ASSERTION_INVALID,
    ),
    ("ERR_VERSION_NOT_SUPPORTED", ERR_VERSION_NOT_SUPPORTED),
    ("ERR_QUEUE_FULL", ERR_QUEUE_FULL),
    ("ERR_DELEGATION_INVALID", ERR_DELEGATION_INVALID),
    (
        "ERR_CONSIGNMENT_MODE_UNSUPPORTED",
        ERR_CONSIGNMENT_MODE_UNSUPPORTED,
    ),
    (
        "ERR_ASSURANCE_LEVEL_UNSUPPORTED",
        ERR_ASSURANCE_LEVEL_UNSUPPORTED,
    ),
    ("ERR_POLICY_UNSUPPORTED", ERR_POLICY_UNSUPPORTED),
    ("ERR_PLAINTEXT_HASH_MISMATCH", ERR_PLAINTEXT_HASH_MISMATCH),
    ("ERR_ISSUER_NOT_ENTITLED", ERR_ISSUER_NOT_ENTITLED),
    ("ERR_GROUP_NOT_FOUND", ERR_GROUP_NOT_FOUND),
];

/// The constants match WMP Core §3.8's table exactly (spec #91): every
/// WMP-range constant is inside -31000..-31099 and appears in the table
/// with the spec's message; nothing outside the table is defined; and
/// `-31021` stays reserved — no constant may hold it and it has no
/// message.
#[test]
fn error_constants_match_the_spec_table() {
    for &(code, message) in SPEC_TABLE {
        assert_eq!(
            error_message(code),
            message,
            "error_message({code}) is not the spec's message"
        );
    }
    for &(name, code) in WMP_ERROR_CONSTANTS {
        assert!(
            (ERR_CODE_MIN..=ERR_CODE_MAX).contains(&code),
            "{name} = {code} is outside the WMP error range {ERR_CODE_MIN}..{ERR_CODE_MAX}"
        );
        assert_ne!(
            code, RESERVED_ERROR_CODE,
            "{name} holds the reserved -31021"
        );
        let Some(&(_, message)) = SPEC_TABLE
            .iter()
            .find(|&&(table_code, _)| table_code == code)
        else {
            panic!("{name} = {code} is not in the WMP Core 3.8 table");
        };
        assert_eq!(
            error_message(code),
            message,
            "{name}'s message is not the spec's"
        );
    }
    assert!(
        !SPEC_TABLE
            .iter()
            .any(|&(code, _)| code == RESERVED_ERROR_CODE),
        "the reserved -31021 must not be in the table"
    );
    assert_eq!(
        error_message(RESERVED_ERROR_CODE),
        "Unknown error",
        "-31021 is reserved: no message may answer it"
    );
}

/// The JSON-RPC 2.0 codes are the standard's (RFC 2.0 §5.1), each with
/// its fixed message — the §3.8 table's upper block.
#[test]
fn jsonrpc_constants_match_the_spec_table() {
    let jsonrpc = [
        ("ERR_PARSE_ERROR", ERR_PARSE_ERROR, -32700),
        ("ERR_INVALID_REQUEST", ERR_INVALID_REQUEST, -32600),
        ("ERR_METHOD_NOT_FOUND", ERR_METHOD_NOT_FOUND, -32601),
        ("ERR_INVALID_PARAMS", ERR_INVALID_PARAMS, -32602),
        ("ERR_INTERNAL_ERROR", ERR_INTERNAL_ERROR, -32603),
    ];
    for (name, actual, spec) in jsonrpc {
        assert_eq!(actual, spec, "{name} is not the JSON-RPC code {spec}");
        let Some(&(_, message)) = SPEC_TABLE.iter().find(|&&(code, _)| code == spec) else {
            panic!("{spec} is not in the WMP Core 3.8 table");
        };
        assert_eq!(error_message(actual), message, "{name}'s message");
    }
}

/// The range bounds are §3.8's: the WMP range is -31000 to -31099, and
/// the profile range starts above it.
#[test]
fn the_wmp_error_range_is_the_spec_s() {
    assert_eq!(ERR_CODE_MIN, -31099);
    assert_eq!(ERR_CODE_MAX, -31000);
    assert_eq!(RESERVED_ERROR_CODE, -31021);
}
