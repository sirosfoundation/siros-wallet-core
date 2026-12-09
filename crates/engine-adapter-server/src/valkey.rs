//! The connection every Valkey-backed store shares: a `fred` client on a
//! dedicated tokio runtime, driven from the stores' synchronous traits.

use std::future::Future;

use fred::prelude::{ClientLike, Config};
use tokio::runtime::{Handle, RuntimeFlavor};

/// A failed Valkey command.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ValkeyError {
    /// The store refused the command, or the connection failed.
    #[error("the valkey command failed: {0}")]
    Command(#[from] fred::error::Error),
    /// The thread that ran the command panicked.
    #[error("the valkey command's thread panicked")]
    Panicked,
}

/// A connected client and the runtime it lives on.
pub(crate) struct Valkey {
    /// The client every command goes through.
    pub(crate) client: fred::prelude::Client,
    /// The store's configuration. A pub/sub listener builds its own client
    /// from it, because a subscribed connection refuses every other command.
    pub(crate) config: Config,
    runtime: Handle,
}

impl Valkey {
    /// Connects to the store at `url`, a RESP URL (`valkey://` or
    /// `redis://`).
    ///
    /// The runtime is never dropped. The engine server is a daemon, and a
    /// drop would strand a listener that runs on it. Its one worker drives
    /// the client's socket tasks and the listener, which wait on I/O. Each
    /// command's caller waits on its own thread.
    pub(crate) fn connect(url: &str) -> Result<Self, String> {
        let config =
            Config::from_url(url).map_err(|err| format!("the valkey url does not parse: {err}"))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|err| format!("the valkey runtime failed: {err}"))?;
        let valkey = Self {
            client: fred::prelude::Client::new(config.clone(), None, None, None),
            config,
            runtime: runtime.handle().clone(),
        };
        std::mem::forget(runtime);
        let client = valkey.client.clone();
        valkey
            .run(async move { client.init().await.map(drop) })
            .map_err(|err| format!("the valkey connection failed: {err}"))?;
        Ok(valkey)
    }

    /// The runtime the client lives on, for a task that outlives one call.
    pub(crate) fn handle(&self) -> &Handle {
        &self.runtime
    }

    /// Runs `command` on the store's runtime and waits for its answer.
    ///
    /// `Handle::block_on` panics inside a runtime, so the wait depends on
    /// the caller's context:
    /// - outside any runtime, it blocks the calling thread;
    /// - on a multi-thread runtime, `block_in_place` moves the worker's
    ///   other tasks off the blocked thread;
    /// - on a current-thread runtime, which cannot block in place, a scoped
    ///   thread outside the runtime runs the command.
    pub(crate) fn run<T, F>(&self, command: F) -> Result<T, ValkeyError>
    where
        F: Future<Output = Result<T, fred::error::Error>> + Send,
        T: Send,
    {
        let answer = match Handle::try_current().map(|current| current.runtime_flavor()) {
            Err(_) => self.runtime.block_on(command),
            Ok(RuntimeFlavor::MultiThread) => {
                tokio::task::block_in_place(|| self.runtime.block_on(command))
            }
            Ok(_) => std::thread::scope(|scope| {
                scope
                    .spawn(|| self.runtime.block_on(command))
                    .join()
                    .map_err(|_| ValkeyError::Panicked)
            })?,
        };
        answer.map_err(ValkeyError::from)
    }
}
