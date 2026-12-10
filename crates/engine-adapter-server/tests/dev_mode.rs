//! The no-authorization-server development mode's constraints
//! (wmp-core §8.2.1, PR #99): never with the `mls` or `mls-optional`
//! security mode, never with a capability whose guarantees rest on
//! authentication (`evidence`, `sign`/`signing`) — and every session it
//! admits is warned. The mode itself (the raw-bearer acceptance, the
//! explicit off-by-default configuration) is the token validator's
//! (#281); this is the gate that keeps what it must not serve out.

use engine_adapter_server::dev_mode::DevModeGate;
use wmp_core::context::RequestContext;
use wmp_core::methods::SessionCreateParams;
use wmp_core::profile::Profile as _;
use wmp_core::session::Session;
use wmp_core::types::Capabilities;

/// A session in `mode` negotiating `capabilities`.
fn session(mode: &str, capabilities: &[(&str, &str)]) -> Session {
    let caps: Capabilities = Capabilities(
        capabilities
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    serde_json::from_str::<Box<serde_json::value::RawValue>>(value)
                        .expect("the capability parses"),
                )
            })
            .collect(),
    );
    Session {
        id: "ses-dev".to_owned(),
        security: serde_json::from_value(serde_json::json!({"mode": mode}))
            .expect("the mode parses"),
        capabilities: caps,
        ..Session::default()
    }
}

/// §8.2.1: "never with `mls` or `mls-optional`" — a create of either
/// security mode is refused; `tls` (and every other mode) passes.
#[test]
fn the_dev_mode_never_serves_mls_sessions() {
    let gate = DevModeGate;
    let ctx = RequestContext::default();
    let params = SessionCreateParams::default();
    for mode in ["mls", "mls-optional"] {
        let mut refused = session(mode, &[]);
        assert!(
            gate.on_session_create(&ctx, &mut refused, &params).is_err(),
            "the development mode never serves {mode} sessions"
        );
    }
    let mut plain = session("tls", &[]);
    assert!(
        gate.on_session_create(&ctx, &mut plain, &params).is_ok(),
        "a tls session passes the gate"
    );
}

/// §8.2.1: never with evidence or signing — a create that negotiates a
/// capability whose guarantees rest on authentication is refused;
/// the ordinary capabilities pass.
#[test]
fn the_dev_mode_never_serves_authentication_resting_capabilities() {
    let gate = DevModeGate;
    let ctx = RequestContext::default();
    let params = SessionCreateParams::default();
    for forbidden in ["evidence", "sign", "signing"] {
        let mut refused = session("tls", &[(forbidden, "{}")]);
        assert!(
            gate.on_session_create(&ctx, &mut refused, &params).is_err(),
            "the development mode never serves {forbidden}"
        );
    }
    let mut ordinary = session(
        "tls",
        &[("messaging", r#"{"max_size": 1024}"#), ("flows", "{}")],
    );
    assert!(
        gate.on_session_create(&ctx, &mut ordinary, &params).is_ok(),
        "the ordinary capabilities pass the gate"
    );
}

/// The gate answers the SESSION's shape alone: the principal in the
/// context is the token validator's business (the raw bearer the mode
/// accepts), and the per-session warning is a log line — the observable
/// is that an ordinary create passes.
#[test]
fn the_gate_answers_the_session_alone() {
    let gate = DevModeGate;
    let ctx = RequestContext {
        principal: Some(wmp_core::principal::Principal::new("dev-bearer", "")),
        ..RequestContext::default()
    };
    let params = SessionCreateParams::default();
    let mut warned = session("tls", &[]);
    assert!(
        gate.on_session_create(&ctx, &mut warned, &params).is_ok(),
        "the ordinary create passes the gate"
    );
}
