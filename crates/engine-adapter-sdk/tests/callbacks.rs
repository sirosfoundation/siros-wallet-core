//! An app's callback that throws anything but `SdkException`. The oracle is UniFFI's own
//! callback trampoline: the generated Kotlin catches every other exception and answers the call
//! status `UNIFFI_CALL_UNEXPECTED_ERROR` with the exception's text, which
//! `RustCallStatus::error` builds the same way.

use engine_adapter_sdk::{SdkError, UniFfiTag};
use uniffi::{LiftReturn, RustCallStatus};

/// Catches an exception outside `SdkException` that panics in the engine: the flow must read it
/// as a host that cannot answer.
#[test]
fn an_exception_outside_sdk_exception_is_an_error_the_flow_handles() {
    let status = RustCallStatus::error("java.lang.IllegalStateException: boom");
    let lifted = <Result<String, SdkError> as LiftReturn<UniFfiTag>>::lift_foreign_return(
        Default::default(),
        status,
    );
    assert!(
        matches!(&lifted, Err(SdkError::Cannot(reason)) if reason.contains("boom")),
        "{lifted:?}"
    );
}
