//! The crate's fault: the core path's own contract broken, or a module that cannot serve.

use std::error::Error;

use siros_explain::Explain;
use siros_openid4vp::plugins::{Detail, Fault};

/// The engine's fault error: the log line, and the error that caused the fault.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "fault")]
struct EngineFault {
    #[explain(skip)]
    detail: Detail,
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The engine's fault, its log line written by `detail`.
pub(crate) fn fault(detail: Detail) -> Fault {
    Fault::new(EngineFault {
        detail,
        cause: None,
    })
}

/// The engine's fault caused by an error, its log line written by `detail`.
pub(crate) fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(EngineFault {
        detail,
        cause: Some(Box::new(cause)),
    })
}
