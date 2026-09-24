//! ## Translator Runtime Module
//!
//! Provides [`TranslatorRuntime`], a structured state-machine orchestrating the translator proxy's
//! initialization, bootstrap stages, background service loops, and graceful teardown or fallback.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use async_channel::{Receiver, Sender, unbounded};
#[cfg(feature = "iroh-transport")]
use stratum_apps::network_helpers::iroh::{
    alpn::SV2_POOL_ALPN, connector::IrohSv2Connector, endpoint::build_endpoint,
};
use stratum_apps::{
    fallback_coordinator::FallbackCoordinator,
    network_helpers::transport::{CompositeSv2Connector, Sv2Connector},
    payout::PayoutMode,
    stratum_core::parsers_sv2::MiningOwned,
    task_manager::TaskManager,
    utils::types::{GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS, InboundFrame, OutboundFrame},
};
use tracing::{debug, error, info, warn};

use crate::{
    TranslatorSv2,
    error::{TproxyError, TproxyErrorKind},
    sv1::Sv1Server,
    sv2::{ChannelManager, Upstream},
    utils::{TproxyMode, UpstreamEntry},
};

struct Io {
    channel_manager_to_upstream_sender: Sender<OutboundFrame>,
    channel_manager_to_upstream_receiver: Receiver<OutboundFrame>,
    upstream_to_channel_manager_sender: Sender<InboundFrame>,
    upstream_to_channel_manager_receiver: Receiver<InboundFrame>,
    channel_manager_to_sv1_server_sender: Sender<MiningOwned>,
    channel_manager_to_sv1_server_receiver: Receiver<MiningOwned>,
    sv1_server_to_channel_manager_sender: Sender<(MiningOwned, Option<String>)>,
    sv1_server_to_channel_manager_receiver: Receiver<(MiningOwned, Option<String>)>,
}

/// The core coordinator of the Translator runtime, parameterized by its current bootstrap `State`.
///
/// It manages the lifecycle of essential sub-services and channels, ensuring resources
/// are correctly initialized, passed to background executors, and cleanly torn down.
pub(super) struct TranslatorRuntime<State> {
    tproxy_mode: TproxyMode,
    fallback_coordinator: FallbackCoordinator,
    task_manager: Arc<TaskManager>,
    translator: TranslatorSv2,
    upstream_addresses: Vec<UpstreamEntry>,
    /// Shared outbound dialer (TCP, plus iroh when configured); built once and reused for
    /// every upstream dial, including fallback reconnects.
    connector: Arc<dyn Sv2Connector + Send + Sync>,
    /// Status counters served by the ehash RPC handler on the shared iroh endpoint.
    #[cfg(feature = "iroh-transport")]
    rpc_status: RpcStatus,
    listen_addr: SocketAddr,
    state: State,
}

pub(super) struct Init;

/// Live status counters shared with the ehash RPC handler.
#[cfg(feature = "iroh-transport")]
#[derive(Clone)]
struct RpcStatus {
    connected_miners: Arc<std::sync::atomic::AtomicU32>,
    upstream_connected: Arc<std::sync::atomic::AtomicBool>,
}

struct IoReady {
    io: Io,
}

struct ChannelManagerReady {
    io: Io,
    channel_manager: Arc<ChannelManager>,
}

pub(super) struct Sv1ServerReady {
    io: Io,
    channel_manager: Arc<ChannelManager>,
    sv1_server: Arc<Sv1Server>,
}

pub(super) struct UpstreamReady {
    sv1_server: Arc<Sv1Server>,
    channel_manager: Arc<ChannelManager>,
}

pub(super) struct Running;

pub(super) struct Failed;

#[must_use = "bootstrap errors include a partially initialized runtime that must be shut down"]
pub(super) struct BootstrapError {
    kind: TproxyErrorKind,
    runtime: TranslatorRuntime<Failed>,
}

impl BootstrapError {
    pub(super) fn into_parts(self) -> (TproxyErrorKind, TranslatorRuntime<Failed>) {
        (self.kind, self.runtime)
    }
}

impl<State> From<(TproxyErrorKind, TranslatorRuntime<State>)> for BootstrapError {
    fn from((kind, runtime): (TproxyErrorKind, TranslatorRuntime<State>)) -> Self {
        Self {
            kind,
            runtime: runtime.into_failed(),
        }
    }
}

impl<State> TranslatorRuntime<State> {
    fn into_failed(self) -> TranslatorRuntime<Failed> {
        TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: self.fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses: self.upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: Failed,
        }
    }

    /// Performs a coordinated, graceful shutdown of the runtime.
    ///
    /// Signals cancellation to all active sub-services and background tasks, awaiting
    /// their clean termination up to a configured graceful timeout, and finally marks the
    /// owning [`TranslatorSv2`] as stopped — callers do not need to do so themselves.
    pub(super) async fn shutdown(self) {
        self.translator.cancellation_token.cancel();

        warn!(
            "Graceful shutdown: waiting {} seconds for tasks to finish",
            GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS
        );
        match tokio::time::timeout(
            Duration::from_secs(GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS),
            self.task_manager.join_all(),
        )
        .await
        {
            Ok(_) => {
                info!("All tasks joined cleanly");
            }
            Err(_) => {
                warn!(
                    "Tasks did not finish within {} seconds, aborting",
                    GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS
                );
                self.task_manager.abort_all().await;
                info!("Joining aborted tasks...");
                self.task_manager.join_all().await;
                warn!("Forced shutdown complete");
            }
        }
        self.translator.mark_stopped();
        info!("TranslatorSv2 shutdown complete.");
    }

    fn payout_mode(&self, user_identity: &str) -> Result<Option<PayoutMode>, TproxyErrorKind> {
        let expected_payout_distribution = self
            .translator
            .config
            .expected_payout_distribution(user_identity)
            .map_err(|e| {
                TproxyErrorKind::InvalidUserIdentity(format!(
                    "invalid payout user_identity `{user_identity}`: {e}"
                ))
            })?;
        if let Some(distribution) = &expected_payout_distribution {
            info!(
                "Payout verification enabled for configured user_identity: {}",
                distribution
            );
        }
        Ok(expected_payout_distribution)
    }
}

impl TranslatorRuntime<Init> {
    pub(super) async fn new(translator: TranslatorSv2) -> Result<Self, TproxyErrorKind> {
        let tproxy_mode = TproxyMode::from(translator.config.aggregate_channels);

        let downstream_addr_ip = translator
            .config
            .downstream_address
            .parse::<std::net::IpAddr>()
            .map_err(|e| TproxyErrorKind::General(format!("Invalid downstream address: {e}")))?;

        let listen_addr = SocketAddr::new(downstream_addr_ip, translator.config.downstream_port);

        let upstream_addresses = translator
            .config
            .upstreams
            .iter()
            .map(|u| UpstreamEntry {
                host: u.address.clone(),
                port: u.port,
                authority_pubkey: u.authority_pubkey,
                tried_or_flagged: false,
                user_identity: u.user_identity.clone(),
                #[cfg(feature = "iroh-transport")]
                iroh_node_id: u.iroh_node_id.clone(),
                #[cfg(feature = "iroh-transport")]
                iroh_relay_url: u.iroh_relay_url.clone(),
                #[cfg(feature = "iroh-transport")]
                prefer_transport: u.prefer_transport,
            })
            .collect();

        // Build the shared outbound dialer once. With `iroh-transport` off this is a thin
        // TCP-only wrapper; with the feature on and an `[iroh]` section configured, it also
        // owns an iroh `Endpoint` that all upstream dials reuse.
        let connector_output = build_connector(&translator.config).await.inspect_err(|e| {
            error!("Failed to build outbound connector: {e:?}");
        })?;
        let connector = connector_output.connector;
        let task_manager = Arc::new(TaskManager::new());

        // Spawn the ehash RPC handler on the shared iroh endpoint so the
        // mobile companion app can query translator status/config.
        #[cfg(feature = "iroh-transport")]
        let rpc_status = {
            let rpc_status = RpcStatus {
                connected_miners: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                upstream_connected: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
            if let Some(rpc_ep) = connector_output.rpc_endpoint {
                let rpc_config = crate::rpc::RpcConfig {
                    sv1_listen_host: translator.config.downstream_address.clone(),
                    sv1_listen_port: translator.config.downstream_port,
                    connected_miners: rpc_status.connected_miners.clone(),
                    upstream_connected: rpc_status.upstream_connected.clone(),
                };
                let rpc_cancel = translator.cancellation_token.clone();
                task_manager.spawn(async move {
                    crate::rpc::run_rpc_handler(
                        rpc_ep,
                        rpc_config,
                        std::time::Instant::now(),
                        rpc_cancel,
                    )
                    .await;
                });
                info!("[ehash-rpc] RPC handler task spawned");
            }
            rpc_status
        };

        Ok(TranslatorRuntime {
            tproxy_mode,
            fallback_coordinator: FallbackCoordinator::new(),
            task_manager,
            translator,
            upstream_addresses,
            connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status,
            listen_addr,
            state: Init,
        })
    }

    /// Drives the linear bootstrap sequence of the translator proxy, transitioning the runtime
    /// from [`Init`] to the active [`Running`] state.
    ///
    /// If an intermediate phase fails, the caller receives the partially initialized
    /// runtime and is responsible for shutting down any resources that were already started.
    pub(super) async fn bootstrap(self) -> Result<TranslatorRuntime<Running>, BootstrapError> {
        let runtime = self.bootstrap_io();
        let runtime = runtime.bootstrap_channel_manager();
        let runtime = runtime.bootstrap_sv1_server();
        let runtime = runtime.try_upstream().await?;
        runtime.start_services().await
    }

    fn bootstrap_io(self) -> TranslatorRuntime<IoReady> {
        let (channel_manager_to_upstream_sender, channel_manager_to_upstream_receiver) =
            unbounded();
        let (upstream_to_channel_manager_sender, upstream_to_channel_manager_receiver) =
            unbounded();
        let (channel_manager_to_sv1_server_sender, channel_manager_to_sv1_server_receiver) =
            unbounded();
        let (sv1_server_to_channel_manager_sender, sv1_server_to_channel_manager_receiver) =
            unbounded();

        TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: self.fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses: self.upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: IoReady {
                io: Io {
                    channel_manager_to_upstream_sender,
                    channel_manager_to_upstream_receiver,
                    upstream_to_channel_manager_sender,
                    upstream_to_channel_manager_receiver,
                    channel_manager_to_sv1_server_sender,
                    channel_manager_to_sv1_server_receiver,
                    sv1_server_to_channel_manager_sender,
                    sv1_server_to_channel_manager_receiver,
                },
            },
        }
    }
}

impl TranslatorRuntime<IoReady> {
    fn bootstrap_channel_manager(self) -> TranslatorRuntime<ChannelManagerReady> {
        let channel_manager = Arc::new(
            ChannelManager::new(
                self.state.io.channel_manager_to_upstream_sender.clone(),
                self.state.io.upstream_to_channel_manager_receiver.clone(),
                self.state.io.channel_manager_to_sv1_server_sender.clone(),
                self.state.io.sv1_server_to_channel_manager_receiver.clone(),
                self.translator.config.supported_extensions.clone(),
                self.translator.config.required_extensions.clone(),
                self.tproxy_mode,
                self.translator.config.max_past_jobs,
                #[cfg(feature = "monitoring")]
                self.translator
                    .config
                    .downstream_difficulty_config
                    .enable_vardiff,
            )
            .with_ehash_hpub(self.translator.config.parsed_ehash_hpub()),
        );

        TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: self.fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses: self.upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: ChannelManagerReady {
                io: self.state.io,
                channel_manager,
            },
        }
    }
}

impl TranslatorRuntime<ChannelManagerReady> {
    fn bootstrap_sv1_server(self) -> TranslatorRuntime<Sv1ServerReady> {
        let sv1_server = Arc::new(Sv1Server::new(
            self.listen_addr,
            self.state.io.channel_manager_to_sv1_server_receiver.clone(),
            self.state.io.sv1_server_to_channel_manager_sender.clone(),
            self.translator.config.clone(),
            self.tproxy_mode,
        ));

        TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: self.fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses: self.upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: Sv1ServerReady {
                io: self.state.io,
                channel_manager: self.state.channel_manager,
                sv1_server,
            },
        }
    }
}

impl TranslatorRuntime<Sv1ServerReady> {
    pub(super) async fn try_upstream(
        mut self,
    ) -> Result<TranslatorRuntime<UpstreamReady>, BootstrapError> {
        if let Err(kind) = self.initialize_upstream().await {
            return Err(BootstrapError::from((kind, self)));
        }

        Ok(TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: self.fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses: self.upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: UpstreamReady {
                sv1_server: self.state.sv1_server,
                channel_manager: self.state.channel_manager,
            },
        })
    }

    /// Initializes the upstream connection list, handling retries, fallbacks, and flagging.
    ///
    /// Upstreams are tried sequentially, each receiving a fixed number of retries before we
    /// advance to the next entry. This ensures we exhaust every healthy upstream before shutting
    /// the translator down.
    ///
    /// The `tried_or_flagged` flag in the `UpstreamEntry` acts as the upstream's state machine:
    ///  `false` means "never tried", while `true` means "already connected or marked as
    /// malicious". Once an upstream is flagged we skip it on future loops
    /// to avoid hammering known-bad endpoints during failover.
    async fn initialize_upstream(&mut self) -> Result<(), TproxyErrorKind> {
        const MAX_RETRIES: usize = 30;
        let upstream_len = self.upstream_addresses.len();

        for i in 0..upstream_len {
            if self.upstream_addresses[i].tried_or_flagged {
                debug!(
                    "Upstream previously marked as malicious, skipping initial attempt warnings."
                );
                continue;
            }

            info!(
                "Trying upstream {} of {}: {}:{}",
                i + 1,
                upstream_len,
                self.upstream_addresses[i].host,
                self.upstream_addresses[i].port
            );

            for attempt in 1..=MAX_RETRIES {
                info!("Connection attempt {}/{}...", attempt, MAX_RETRIES);
                tokio::time::sleep(Duration::from_secs(2)).await;

                let upstream_entry = &self.upstream_addresses[i];
                match self.try_initialize_upstream_single(upstream_entry).await {
                    Ok(()) => {
                        let user_identity = self.upstream_addresses[i].user_identity.to_string();
                        let payout_mode = self.payout_mode(&user_identity)?;

                        self.state
                            .channel_manager
                            .set_expected_payout_distribution(payout_mode);
                        self.state.sv1_server.set_user_identity(user_identity);

                        self.upstream_addresses[i].tried_or_flagged = true;
                        return Ok(());
                    }
                    Err(e) => {
                        if e.action.is_shutdown() {
                            error!("Fatal shutdown signal during upstream setup: {:?}", e.kind);
                            return Err(e.kind);
                        }

                        warn!(
                            "Attempt {}/{} failed for {}:{}: {:?}",
                            attempt,
                            MAX_RETRIES,
                            self.upstream_addresses[i].host,
                            self.upstream_addresses[i].port,
                            e
                        );
                        if attempt == MAX_RETRIES {
                            warn!(
                                "Max retries reached for {}:{}, moving to next upstream",
                                self.upstream_addresses[i].host, self.upstream_addresses[i].port
                            );
                        }
                    }
                }
            }
            self.upstream_addresses[i].tried_or_flagged = true;
        }

        tracing::error!("All upstreams failed after {} retries each", MAX_RETRIES);
        Err(TproxyErrorKind::CouldNotInitiateSystem)
    }

    // Attempts to initialize a single upstream.
    #[cfg_attr(not(test), hotpath::measure)]
    async fn try_initialize_upstream_single(
        &self,
        upstream_addr: &UpstreamEntry,
    ) -> Result<(), TproxyError<crate::error::Upstream>> {
        let upstream = Upstream::new(
            upstream_addr,
            self.connector.clone(),
            self.state.io.upstream_to_channel_manager_sender.clone(),
            self.state.io.channel_manager_to_upstream_receiver.clone(),
            self.translator.cancellation_token.clone(),
            self.fallback_coordinator.clone(),
            self.task_manager.clone(),
            self.translator.config.required_extensions.clone(),
        )
        .await?;

        upstream
            .start(
                self.translator.cancellation_token.clone(),
                self.fallback_coordinator.clone(),
                self.task_manager.clone(),
            )
            .await?;
        Ok(())
    }
}

impl TranslatorRuntime<UpstreamReady> {
    /// Activates the background execution loops of the SV1 server, [`ChannelManager`], and
    /// monitoring server, transitioning the runtime to [`Running`].
    pub(super) async fn start_services(self) -> Result<TranslatorRuntime<Running>, BootstrapError> {
        info!("Launching SV1 server...");
        if let Err(e) = self
            .state
            .sv1_server
            .clone()
            .start(
                self.translator.cancellation_token.clone(),
                self.fallback_coordinator.clone(),
                self.task_manager.clone(),
            )
            .await
        {
            error!("SV1 server startup failed: {e:?}");
            return Err(BootstrapError::from((e.kind, self)));
        }

        #[cfg(feature = "iroh-transport")]
        {
            self.rpc_status
                .upstream_connected
                .store(true, std::sync::atomic::Ordering::Relaxed);

            // Periodically update the miner count for the RPC handler. The SV1 server is
            // rebuilt on fallback, so the updater is scoped to this session.
            let downstreams = self.state.sv1_server.downstreams.clone();
            let miner_count = self.rpc_status.connected_miners.clone();
            let count_token = self.translator.cancellation_token.clone();
            let fallback_token = self.fallback_coordinator.token();
            self.task_manager.spawn(async move {
                loop {
                    miner_count.store(
                        downstreams.len() as u32,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        _ = count_token.cancelled() => break,
                        _ = fallback_token.cancelled() => break,
                    }
                }
            });
        }

        // Side-channel for per-miner RegisterChannelPubkey: the SV1 server opens the
        // upstream channel before the hpub username is known and later forwards
        // `(channel_id, hpub)` here once authorize arrives, so the ChannelManager can
        // relay it upstream. Rewired on every (re)start since both ends are rebuilt
        // on fallback.
        let (register_pubkey_sender, register_pubkey_receiver) = async_channel::unbounded();
        self.state
            .sv1_server
            .set_register_pubkey_sender(register_pubkey_sender);
        self.state
            .channel_manager
            .clone()
            .spawn_register_pubkey_listener(
                register_pubkey_receiver,
                self.translator.cancellation_token.clone(),
                self.fallback_coordinator.token(),
                self.task_manager.clone(),
            );

        info!("Launching ChannelManager tasks...");
        ChannelManager::run_channel_manager_tasks(
            self.state.channel_manager.clone(),
            self.translator.cancellation_token.clone(),
            self.fallback_coordinator.clone(),
            self.task_manager.clone(),
        )
        .await;

        #[cfg(feature = "monitoring")]
        if let Some(monitoring_addr) = self.translator.config.monitoring_address() {
            info!("Initializing monitoring server on http://{monitoring_addr}");
            if let Err(e) = self.start_monitoring_tasks(monitoring_addr) {
                error!("Failed to initialize monitoring tasks: {e}");
                return Err(BootstrapError::from((e, self)));
            }
        }

        Ok(TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: self.fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses: self.upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: Running,
        })
    }

    #[cfg(feature = "monitoring")]
    fn start_monitoring_tasks(&self, monitoring_addr: SocketAddr) -> Result<(), TproxyErrorKind> {
        let refresh_interval = Duration::from_secs(
            self.translator
                .config
                .monitoring_cache_refresh_secs()
                .unwrap_or(15),
        );

        let monitoring_server = stratum_apps::monitoring::MonitoringServer::new(
            monitoring_addr,
            Some(self.state.channel_manager.clone()),
            None,
            refresh_interval,
        )
        .map_err(|e| {
            TproxyErrorKind::General(format!("failed to initialize monitoring server: {e}"))
        })?
        .with_sv1_monitoring(self.state.sv1_server.clone())
        .map_err(|e| TproxyErrorKind::General(format!("failed to add SV1 monitoring: {e}")))?;

        let cancellation_token_clone = self.translator.cancellation_token.clone();
        let fallback_coordinator_token = self.fallback_coordinator.token();
        let shutdown_signal = async move {
            tokio::select! {
                _ = cancellation_token_clone.cancelled() => {
                    info!("Monitoring server: received shutdown signal.");
                }
                _ = fallback_coordinator_token.cancelled() => {
                    info!("Monitoring server: fallback triggered.");
                }
            }
        };

        let monitoring_fallback = self.fallback_coordinator.clone();
        self.task_manager.spawn({
            let cancellation_token = self.translator.cancellation_token.clone();
            async move {
                let fallback_handler = monitoring_fallback.register();

                if let Err(e) = monitoring_server.run(shutdown_signal).await {
                    error!("Monitoring server error: {:?}", e);
                    cancellation_token.cancel();
                }

                fallback_handler.done();
                info!("Monitoring server task exited and signaled fallback coordinator");
            }
        });

        let telemetry_fallback = self.fallback_coordinator.clone();
        self.task_manager.spawn({
            let cancellation_token = self.translator.cancellation_token.clone();
            let sv1_server = self.state.sv1_server.clone();
            async move {
                let fallback_token = telemetry_fallback.token();
                let fallback_handler = telemetry_fallback.register();

                sv1_server
                    .run_miner_telemetry_loop(refresh_interval, cancellation_token, fallback_token)
                    .await;

                fallback_handler.done();
                info!("SV1 miner telemetry task exited and signaled fallback coordinator");
            }
        });

        Ok(())
    }
}

pub(super) enum RuntimeEvent {
    Shutdown,
    Fallback,
}

impl TranslatorRuntime<Running> {
    pub(super) async fn wait(&self) -> RuntimeEvent {
        let fallback_token = self.fallback_coordinator.token();
        let cancellation_token = self.translator.cancellation_token.clone();

        tokio::select! {
            biased;
            _ = cancellation_token.cancelled() => RuntimeEvent::Shutdown,
            _ = fallback_token.cancelled() => RuntimeEvent::Fallback,
        }
    }

    pub(super) async fn cleanup_for_fallback(self) -> TranslatorRuntime<Sv1ServerReady> {
        info!("Preparing fallback");
        self.fallback_coordinator.trigger_fallback_and_wait().await;
        info!("All components finished fallback cleanup");

        let fresh_fallback_coordinator = FallbackCoordinator::new();

        // Reset the per-upstream "tried" flags so previously-connected upstreams are
        // eligible for reconnection during a genuine upstream fallback (e.g. the pool/JDC
        // link dropped). Without this, a single-upstream setup would skip the flagged
        // upstream and shut down. Downstream (miner) disconnects never reach this path:
        // their forward failures are logged, not escalated to fallback.
        let mut upstream_addresses = self.upstream_addresses;
        for upstream_entry in upstream_addresses.iter_mut() {
            upstream_entry.tried_or_flagged = false;
        }

        TranslatorRuntime {
            tproxy_mode: self.tproxy_mode,
            fallback_coordinator: fresh_fallback_coordinator,
            task_manager: self.task_manager,
            translator: self.translator,
            upstream_addresses,
            connector: self.connector,
            #[cfg(feature = "iroh-transport")]
            rpc_status: self.rpc_status,
            listen_addr: self.listen_addr,
            state: Init,
        }
        .bootstrap_io()
        .bootstrap_channel_manager()
        .bootstrap_sv1_server()
    }
}

/// Output of [`build_connector`]: the outbound dialer plus, when iroh is
/// active, a clone of the endpoint suitable for the inbound RPC accept loop.
struct ConnectorOutput {
    connector: Arc<dyn Sv2Connector + Send + Sync>,
    #[cfg(feature = "iroh-transport")]
    rpc_endpoint: Option<stratum_apps::network_helpers::iroh::Endpoint>,
}

/// Build the translator's outbound dialer.
///
/// With `iroh-transport` off this is always a TCP-only
/// [`CompositeSv2Connector::tcp_only`]. With the feature on, if the
/// translator's `[iroh]` config block is present we additionally build an
/// iroh [`Endpoint`](iroh::Endpoint) and wrap it in an [`IrohSv2Connector`]
/// (registered with [`SV2_POOL_ALPN`] because the translator dials pools).
///
/// The shared endpoint is also cloned and returned so the RPC handler can
/// accept inbound connections on the same identity/port.
async fn build_connector(
    config: &crate::config::TranslatorConfig,
) -> Result<ConnectorOutput, TproxyErrorKind> {
    #[cfg(feature = "iroh-transport")]
    {
        if let Some(iroh_cfg) = config.iroh() {
            info!("[iroh-transport] resolving translator iroh connector config");
            let mut resolved = iroh_cfg.resolve().map_err(|e| {
                error!(error = ?e, "Failed to resolve translator iroh config: {e}");
                TproxyErrorKind::CouldNotInitiateSystem
            })?;

            // Register both the pool ALPN (for outbound dials) and the ehash
            // RPC ALPN (for inbound companion-app queries) on the endpoint.
            resolved.endpoint_config.alpns = vec![
                SV2_POOL_ALPN.to_vec(),
                crate::rpc::ALPN_EHASH_RPC_V1.to_vec(),
            ];

            let endpoint = build_endpoint(&resolved.endpoint_config)
                .await
                .map_err(|e| {
                    error!(error = ?e, "Failed to build iroh endpoint: {e}");
                    TproxyErrorKind::CouldNotInitiateSystem
                })?;

            // Clone the endpoint for the RPC handler before moving it into
            // the connector. iroh::Endpoint is Arc-backed so this is cheap.
            let rpc_endpoint = endpoint.clone();

            info!(
                listen_address = %resolved.endpoint_config.listen_address,
                "[iroh-transport] translator iroh endpoint bound for outbound dials"
            );

            let iroh_connector = IrohSv2Connector::new(
                endpoint,
                resolved.connection_overrides,
                SV2_POOL_ALPN,
                resolved.per_request_timeout,
            );

            return Ok(ConnectorOutput {
                connector: Arc::new(CompositeSv2Connector::new(iroh_connector)),
                rpc_endpoint: Some(rpc_endpoint),
            });
        }
    }

    // No iroh config (or feature disabled) -- TCP-only composite. We still
    // route through `CompositeSv2Connector` so the dial site is uniform.
    let _ = config;
    Ok(ConnectorOutput {
        connector: Arc::new(CompositeSv2Connector::tcp_only()),
        #[cfg(feature = "iroh-transport")]
        rpc_endpoint: None,
    })
}
