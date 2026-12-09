//! The connection every Valkey-backed store shares: a `fred` client on a
//! dedicated tokio runtime, driven from the stores' synchronous traits.

use std::future::Future;
use std::time::Duration;

use fred::clients::SubscriberClient;
use fred::prelude::{ClientLike, Config, ConnectionConfig, PerformanceConfig, ReconnectPolicy};
use tokio::runtime::{Handle, RuntimeFlavor};

/// How long a command waits for its answer. A store that does not answer
/// within it fails the command, so no caller waits on a dead store.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// The first and the longest wait between two reconnect attempts, in
/// milliseconds.
const RECONNECT_DELAY_MS: (u32, u32) = (100, 2_000);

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
///
/// Each client of the store follows [`Settings`]: it reconnects after the
/// store drops it, it sends each command once, and it fails a command that
/// gets no answer.
pub(crate) struct Valkey {
    /// The client every command goes through.
    pub(crate) client: fred::prelude::Client,
    /// The store's configuration. A pub/sub listener builds its own client
    /// from it, because a subscribed connection refuses every other command.
    config: Config,
    runtime: Handle,
}

/// The settings of every client of the store.
struct Settings {
    performance: PerformanceConfig,
    connection: ConnectionConfig,
    reconnect: ReconnectPolicy,
}

impl Settings {
    /// - A dropped connection reconnects for ever, after a wait that doubles
    ///   from 100 ms to 2 s.
    /// - A command is sent once. `SET NX`, the compare-and-set script and
    ///   `INCR` change the store, so a replay after a lost reply would apply
    ///   them twice.
    /// - A command fails after [`COMMAND_TIMEOUT`].
    fn new() -> Self {
        let (first, longest) = RECONNECT_DELAY_MS;
        Self {
            performance: PerformanceConfig {
                default_command_timeout: COMMAND_TIMEOUT,
                ..PerformanceConfig::default()
            },
            connection: ConnectionConfig {
                max_command_attempts: 1,
                ..ConnectionConfig::default()
            },
            reconnect: ReconnectPolicy::new_exponential(0, first, longest, 2),
        }
    }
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
        let settings = Settings::new();
        let valkey = Self {
            client: fred::prelude::Client::new(
                config.clone(),
                Some(settings.performance),
                Some(settings.connection),
                Some(settings.reconnect),
            ),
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

    /// A new, unconnected client for a pub/sub listener. It subscribes again
    /// to its channels after each reconnect, once the listener runs
    /// [`SubscriberClient::manage_subscriptions`].
    pub(crate) fn subscriber(&self) -> SubscriberClient {
        let settings = Settings::new();
        SubscriberClient::new(
            self.config.clone(),
            Some(settings.performance),
            Some(settings.connection),
            Some(settings.reconnect),
        )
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
