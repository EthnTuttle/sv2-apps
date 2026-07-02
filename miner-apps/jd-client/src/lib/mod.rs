use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::Duration,
};

use async_channel::{unbounded, Receiver, Sender};
use bitcoin_core_sv2::template_distribution_protocol::CancellationToken;
use stratum_apps::{
    fallback_coordinator::FallbackCoordinator,
    stratum_core::{
        bitcoin::{consensus::Encodable, Amount, TxOut},
        parsers_sv2::JobDeclaration,
    },
    task_manager::TaskManager,
    tp_type::TemplateProviderType,
    utils::types::{Sv2Frame, GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS},
};
use tokio::sync::Notify;
use tracing::{debug, error, info, warn};

use crate::{
    channel_manager::ChannelManager,
    config::JobDeclaratorClientConfig,
    error::JDCErrorKind,
    jd_mode::JDMode,
    job_declarator::JobDeclarator,
    template_receiver::{
        bitcoin_core::{connect_to_bitcoin_core, BitcoinCoreSv2TDPConfig},
        sv2_tp::Sv2Tp,
    },
    upstream::Upstream,
    utils::{UpstreamEntry, UpstreamState},
};

mod channel_manager;
pub mod config;
mod downstream;
pub mod ehash_mint;
pub mod error;
#[cfg(feature = "iroh-transport")]
pub mod iroh_admin;
#[cfg(feature = "iroh-transport")]
pub mod mobile_rpc;
mod io_task;
pub mod jd_mode;
mod job_declarator;
#[cfg(feature = "monitoring")]
pub mod monitoring;
pub mod pool_mining;
mod template_receiver;
mod upstream;
pub mod utils;

/// Represent Job Declarator Client
#[derive(Clone)]
pub struct JobDeclaratorClient {
    config: JobDeclaratorClientConfig,
    cancellation_token: CancellationToken,
    shutdown_notify: Arc<Notify>,
    is_alive: Arc<AtomicBool>,
    #[cfg(feature = "iroh-transport")]
    iroh_admission: stratum_apps::network_helpers::iroh::admission::AdmissionHandle,
}

#[cfg_attr(not(test), hotpath::measure_all)]
impl JobDeclaratorClient {
    /// Creates a new [`JobDeclaratorClient`] instance.
    pub fn new(config: JobDeclaratorClientConfig) -> Self {
        Self {
            config,
            cancellation_token: CancellationToken::new(),
            shutdown_notify: Arc::new(Notify::new()),
            is_alive: Arc::new(AtomicBool::new(true)),
            #[cfg(feature = "iroh-transport")]
            iroh_admission: stratum_apps::network_helpers::iroh::admission::AdmissionHandle::pair_then_allowlist(
                std::collections::BTreeSet::new(),
            ),
        }
    }

    /// Generate a pair invitation for a remote translator.
    ///
    /// Returns an `ehash-pair://` URI that the translator can consume to pair
    /// with this JDC over Iroh.
    #[cfg(feature = "iroh-transport")]
    pub async fn generate_pair_invitation(&self) -> Result<String, String> {
        let iroh_config = self
            .config
            .iroh_downstream()
            .ok_or_else(|| "iroh downstream not configured".to_string())?;

        let invitation = iroh_admin::generate_pair_invitation(
            iroh_config,
            &self.iroh_admission,
            &self.config.authority_public_key().to_string(),
        )
        .await?;

        Ok(invitation.to_uri())
    }

    /// Returns a clone of the iroh admission handle (for monitoring endpoints).
    #[cfg(feature = "iroh-transport")]
    pub fn iroh_admission(&self) -> stratum_apps::network_helpers::iroh::admission::AdmissionHandle {
        self.iroh_admission.clone()
    }

    /// Starts the Job Declarator Client (JDC) main loop.
    pub async fn start(&self) {
        info!("Job declarator client starting... setting up subsystems");

        let mode = JDMode::new(self.config.mode);

        let mut fallback_coordinator = FallbackCoordinator::new();
        let task_manager = Arc::new(TaskManager::new());

        let (channel_manager_to_upstream_sender, channel_manager_to_upstream_receiver) =
            unbounded();
        let (upstream_to_channel_manager_sender, upstream_to_channel_manager_receiver) =
            unbounded();

        let (channel_manager_to_jd_sender, channel_manager_to_jd_receiver) = unbounded();
        let (jd_to_channel_manager_sender, jd_to_channel_manager_receiver) = unbounded();

        let (downstream_to_channel_manager_sender, downstream_to_channel_manager_receiver) =
            unbounded();

        let (channel_manager_to_tp_sender, channel_manager_to_tp_receiver) = unbounded();
        let (tp_to_channel_manager_sender, tp_to_channel_manager_receiver) = unbounded();

        debug!("Channels initialized.");

        // Initialize ehash-mint client if configured. The mint task starts first so we can
        // receive the coinbase script via MintConnectionSetup before building miner_coinbase_outputs.
        let (ehash_report_sender, mint_coinbase_script) =
            if let Some((ehash_client, ehash_receiver)) =
                ehash_mint::EhashMintClient::new(self.config.ehash_mint())
            {
                info!("ehash-mint integration enabled");
                let sender = ehash_client.report_sender();

                let cancellation_token_ehash = self.cancellation_token.clone();
                let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(1);
                task_manager.spawn(async move {
                    cancellation_token_ehash.cancelled().await;
                    let _ = shutdown_tx.send(());
                });

                let script_rx = ehash_mint::start_mint_task(
                    self.config.ehash_mint().clone(),
                    ehash_receiver,
                    shutdown_rx,
                );

                let coinbase_script = match tokio::time::timeout(
                    Duration::from_secs(60),
                    script_rx,
                )
                .await
                {
                    Ok(Ok(script)) => script,
                    Ok(Err(e)) => {
                        error!(error = ?e, "ehash-mint task exited before sending coinbase script");
                        self.cancellation_token.cancel();
                        self.shutdown_notify.notify_waiters();
                        self.is_alive.store(false, Ordering::Relaxed);
                        return;
                    }
                    Err(_) => {
                        error!("Timed out waiting for MintConnectionSetup coinbase script (60s)");
                        self.cancellation_token.cancel();
                        self.shutdown_notify.notify_waiters();
                        self.is_alive.store(false, Ordering::Relaxed);
                        return;
                    }
                };

                (sender, Some(coinbase_script))
            } else {
                (ehash_mint::ShareReportSender::Inactive, None)
            };

        // Build coinbase outputs: use mint-provided script when available, else config.
        let miner_coinbase_outputs = if let Some(script) = mint_coinbase_script {
            vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: script,
            }]
        } else {
            vec![self.config.get_txout()]
        };
        let mut encoded_outputs = vec![];
        if let Err(e) = miner_coinbase_outputs.consensus_encode(&mut encoded_outputs) {
            error!(error = ?e, "Invalid coinbase output in config");
            self.cancellation_token.cancel();
            self.shutdown_notify.notify_waiters();
            self.is_alive.store(false, Ordering::Relaxed);
            return;
        }

        let channel_manager = match ChannelManager::new(
            self.config.clone(),
            channel_manager_to_upstream_sender.clone(),
            upstream_to_channel_manager_receiver.clone(),
            channel_manager_to_jd_sender.clone(),
            jd_to_channel_manager_receiver.clone(),
            channel_manager_to_tp_sender.clone(),
            tp_to_channel_manager_receiver.clone(),
            downstream_to_channel_manager_receiver,
            encoded_outputs.clone(),
            self.config.supported_extensions().to_vec(),
            self.config.required_extensions().to_vec(),
            mode.clone(),
            ehash_report_sender.clone(),
        )
        .await
        {
            Ok(channel_manager) => channel_manager,
            Err(e) => {
                error!(error = ?e, "Failed to initialize channel manager");
                self.cancellation_token.cancel();
                self.shutdown_notify.notify_waiters();
                self.is_alive.store(false, Ordering::Relaxed);
                return;
            }
        };

        // Start monitoring server if configured
        #[cfg(feature = "monitoring")]
        if let Some(monitoring_addr) = self.config.monitoring_address() {
            info!(
                "Initializing monitoring server on http://{}",
                monitoring_addr
            );

            let mut monitoring_server = match stratum_apps::monitoring::MonitoringServer::new(
                monitoring_addr,
                Some(Arc::new(channel_manager.clone())), // SV2 channels opened with servers
                Some(Arc::new(channel_manager.clone())), // SV2 channels opened with clients
                std::time::Duration::from_secs(
                    self.config.monitoring_cache_refresh_secs().unwrap_or(15),
                ),
            ) {
                Ok(monitoring_server) => Some(monitoring_server),
                Err(e) => {
                    error!(error = ?e, "Failed to initialize monitoring server");
                    None
                }
            };

            #[cfg(feature = "iroh-transport")]
            if let Some(iroh_config) = self.config.iroh_downstream() {
                if iroh_config.enabled {
                    let key_path = iroh_config
                        .secret_key_path
                        .clone()
                        .unwrap_or_else(|| std::path::PathBuf::from("./jdc-iroh-secret.ed25519"));
                    match iroh_admin::read_node_id_from_key(&key_path) {
                        Ok(node_id) => {
                            if let Some(server) = monitoring_server.take() {
                                monitoring_server = Some(server.with_iroh_node_id(node_id));
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "Could not read Iroh node_id for monitoring");
                        }
                    }
                }
            }

            if let Some(monitoring_server) = monitoring_server {
                // Create shutdown signal using cancellation token
                let cancellation_token_clone = self.cancellation_token.clone();
                let fallback_coordinator_token = fallback_coordinator.token();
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

                let fallback_coordinator_clone = fallback_coordinator.clone();
                task_manager.spawn({
                    let cancellation_token = self.cancellation_token.clone();
                    async move {
                        // we just spawned a new task that's relevant to fallback coordination
                        // so register it with the fallback coordinator
                        let fallback_handler = fallback_coordinator_clone.register();

                        if let Err(e) = monitoring_server.run(shutdown_signal).await {
                            error!("Monitoring server error: {:?}", e);
                            cancellation_token.cancel();
                        }

                        // signal fallback coordinator that this task has completed its cleanup
                        fallback_handler.done();
                        info!("Monitoring server task exited and signaled fallback coordinator");
                    }
                });
            }
        }

        // Start mobile RPC handler (companion app) if iroh is configured
        #[cfg(feature = "iroh-transport")]
        {
            if let Some(iroh_config) = self.config.iroh_downstream() {
                if iroh_config.enabled {
                    use std::sync::atomic::AtomicU64;
                    use stratum_apps::network_helpers::iroh::endpoint::{
                        build_endpoint, EndpointBuildConfig,
                    };

                    let secret_key_path = iroh_config
                        .secret_key_path
                        .clone()
                        .unwrap_or_else(|| std::path::PathBuf::from("./jdc-iroh-secret.ed25519"));

                    let ep_cfg = EndpointBuildConfig {
                        alpns: vec![mobile_rpc::ALPN_EHASH_RPC_V1.to_vec()],
                        secret_key_path,
                        ..Default::default()
                    };

                    match build_endpoint(&ep_cfg).await {
                        Ok(ep) => {
                            let rpc_config = mobile_rpc::MobileRpcConfig {
                                is_mining: Arc::new(AtomicBool::new(false)),
                                hashrate_hps: Arc::new(AtomicU64::new(0)),
                                shares_submitted: Arc::new(AtomicU64::new(0)),
                                shares_accepted: Arc::new(AtomicU64::new(0)),
                                upstream_name: "unknown".to_string(),
                                mode: if self.config.mode == config::ConfigJDCMode::PoolMining {
                                    "pool"
                                } else {
                                    "jd"
                                }
                                .to_string(),
                            };
                            let rpc_cancel = self.cancellation_token.clone();
                            task_manager.spawn(async move {
                                mobile_rpc::run_mobile_rpc_handler(
                                    ep,
                                    rpc_config,
                                    std::time::Instant::now(),
                                    rpc_cancel,
                                )
                                .await;
                            });
                            info!("[ehash-mobile-rpc] Mobile RPC handler spawned");
                        }
                        Err(e) => {
                            warn!(
                                error = ?e,
                                "[ehash-mobile-rpc] Failed to build RPC endpoint; mobile app will not connect"
                            );
                        }
                    }
                }
            }
        }

        let initial_channel_manager = channel_manager.clone();
        let mut bitcoin_core_sv2_join_handle: Option<JoinHandle<()>> = None;
        let mut bitcoin_core_sv2_cancellation_token: Option<CancellationToken> = None;

        match self.config.template_provider_type().cloned() {
            Some(TemplateProviderType::Sv2Tp {
                address,
                public_key,
            }) => {
                let template_receiver = match Sv2Tp::new(
                    address.clone(),
                    public_key,
                    channel_manager_to_tp_receiver,
                    tp_to_channel_manager_sender,
                    self.cancellation_token.clone(),
                    task_manager.clone(),
                )
                .await
                {
                    Ok(template_receiver) => template_receiver,
                    Err(e) => {
                        error!(error = ?e, "Failed to initialize SV2 template receiver");
                        self.cancellation_token.cancel();
                        self.shutdown_notify.notify_waiters();
                        self.is_alive.store(false, Ordering::Relaxed);
                        return;
                    }
                };

                let cancellation_token_tp = self.cancellation_token.clone();
                let task_manager_cl = task_manager.clone();

                if let Err(e) = template_receiver
                    .start(address, cancellation_token_tp, task_manager_cl)
                    .await
                {
                    error!(error = ?e, "Failed to start SV2 template receiver");
                    self.cancellation_token.cancel();
                    self.shutdown_notify.notify_waiters();
                    self.is_alive.store(false, Ordering::Relaxed);
                    return;
                }

                info!("Sv2 Template Provider setup done");
            }
            Some(TemplateProviderType::BitcoinCoreIpc {
                network,
                data_dir,
                fee_threshold,
                min_interval,
            }) => {
                let unix_socket_path = match stratum_apps::tp_type::resolve_ipc_socket_path(
                    &network, data_dir,
                ) {
                    Some(unix_socket_path) => unix_socket_path,
                    None => {
                        error!(
                                "Could not determine Bitcoin data directory. Please set data_dir in config."
                            );
                        self.cancellation_token.cancel();
                        self.shutdown_notify.notify_waiters();
                        self.is_alive.store(false, Ordering::Relaxed);
                        return;
                    }
                };

                info!(
                    "Using Bitcoin Core IPC socket at: {}",
                    unix_socket_path.display()
                );

                // incoming and outgoing TDP channels from the perspective of BitcoinCoreSv2TDP
                let incoming_tdp_receiver = channel_manager_to_tp_receiver.clone();
                let outgoing_tdp_sender = tp_to_channel_manager_sender.clone();

                let bitcoin_core_cancellation_token = CancellationToken::new();
                let bitcoin_core_config = BitcoinCoreSv2TDPConfig {
                    unix_socket_path,
                    fee_threshold,
                    min_interval,
                    incoming_tdp_receiver,
                    outgoing_tdp_sender,
                    cancellation_token: bitcoin_core_cancellation_token.clone(),
                };

                bitcoin_core_sv2_cancellation_token = Some(bitcoin_core_cancellation_token);
                bitcoin_core_sv2_join_handle = Some(
                    connect_to_bitcoin_core(
                        bitcoin_core_config,
                        self.cancellation_token.clone(),
                        task_manager.clone(),
                    )
                    .await,
                );
            }
            None => {
                info!("No template provider configured (PoolMining mode)");
            }
        }

        let mut upstream_addresses: Vec<_> = self
            .config
            .upstreams()
            .iter()
            .map(|u| UpstreamEntry {
                pool_host: u.pool_address.clone(),
                pool_port: u.pool_port,
                jds_host: u.jds_address.clone(),
                jds_port: u.jds_port,
                authority_pubkey: u.authority_pubkey,
                tried_or_flagged: false,
                user_identity: u.user_identity.clone().unwrap_or_default(),
                #[cfg(feature = "iroh-transport")]
                iroh_pool_node_id: u.iroh_pool_node_id.clone(),
                #[cfg(feature = "iroh-transport")]
                iroh_jds_node_id: u.iroh_jds_node_id.clone(),
                #[cfg(feature = "iroh-transport")]
                iroh_relay_url: u.iroh_relay_url.clone(),
                #[cfg(feature = "iroh-transport")]
                prefer_transport: u.prefer_transport,
            })
            .collect();

        channel_manager
            .clone()
            .start(
                self.cancellation_token.clone(),
                fallback_coordinator.clone(),
                task_manager.clone(),
                miner_coinbase_outputs.clone(),
            )
            .await;

        if self.config.mode == config::ConfigJDCMode::PoolMining {
            if upstream_addresses.is_empty() {
                error!("No upstreams configured for PoolMining mode");
                self.cancellation_token.cancel();
            } else {
                info!("Starting in pool mining mode (Mining Protocol only, no JD)");
                mode.set_pool_mining();

                // Try to connect to the first upstream (pool only, no JDS)
                let upstream_entry = &upstream_addresses[0];
                match pool_mining::initialize_upstream(
                    upstream_entry,
                    upstream_to_channel_manager_sender.clone(),
                    channel_manager_to_upstream_receiver.clone(),
                    self.cancellation_token.clone(),
                    fallback_coordinator.clone(),
                    task_manager.clone(),
                    self.config.required_extensions().to_vec(),
                )
                .await
                {
                    Ok(upstream) => {
                        upstream
                            .start(
                                self.config.min_supported_version(),
                                self.config.max_supported_version(),
                                self.cancellation_token.clone(),
                                fallback_coordinator.clone(),
                                task_manager.clone(),
                            )
                            .await;

                        // In PoolMining mode, proactively open a channel with the pool
                        // so we receive NewExtendedMiningJob before any downstream connects.
                        use stratum_apps::stratum_core::mining_sv2::OpenExtendedMiningChannel;
                        use stratum_apps::stratum_core::parsers_sv2::{AnyMessage, Mining};
                        use stratum_apps::utils::types::Sv2Frame;

                        let channel_user_identity = if upstream_entry.user_identity.is_empty() {
                            self.config.jdc_signature().to_string()
                        } else {
                            upstream_entry.user_identity.clone()
                        };
                        initial_channel_manager
                            .set_user_identity(channel_user_identity.clone());
                        let open_channel = OpenExtendedMiningChannel {
                            user_identity: channel_user_identity.try_into().unwrap(),
                            request_id: 1,
                            nominal_hash_rate: 1_000_000.0,
                            max_target: [0xff_u8; 32].into(),
                            min_extranonce_size: 6,
                        };
                        let message = Mining::OpenExtendedMiningChannel(open_channel).into_static();
                        let sv2_frame: Sv2Frame = AnyMessage::Mining(message).try_into().unwrap();
                        let _ = channel_manager_to_upstream_sender.send(sv2_frame).await;

                        channel_manager
                            .upstream_state
                            .set(UpstreamState::Pending);
                    }
                    Err(e) => {
                        error!("Failed to connect to pool in PoolMining mode: {:?}", e);
                        mode.set_solo_mining();
                    }
                }
            }
        } else if self.config.mode == config::ConfigJDCMode::SoloMining {
            if !upstream_addresses.is_empty() {
                warn!(
                    "Solo mining mode configured but upstreams are present - they will be ignored"
                );
            }
            info!("Starting in solo mining mode");
            mode.set_solo_mining();
        } else if upstream_addresses.is_empty() {
            error!(
                "No upstreams configured for {:?} mode - at least one upstream is required",
                self.config.mode
            );
            self.cancellation_token.cancel();
        } else {
            info!("Attempting to initialize upstream...");

            match self
                .initialize_jd(
                    &mut upstream_addresses,
                    channel_manager_to_upstream_receiver.clone(),
                    upstream_to_channel_manager_sender.clone(),
                    channel_manager_to_jd_receiver.clone(),
                    jd_to_channel_manager_sender.clone(),
                    self.cancellation_token.clone(),
                    fallback_coordinator.clone(),
                    mode.clone(),
                    task_manager.clone(),
                )
                .await
            {
                Ok((upstream, job_declarator_opt, user_identity)) => {
                    initial_channel_manager.set_user_identity(user_identity);

                    upstream
                        .start(
                            self.config.min_supported_version(),
                            self.config.max_supported_version(),
                            self.cancellation_token.clone(),
                            fallback_coordinator.clone(),
                            task_manager.clone(),
                        )
                        .await;

                    if let Some(job_declarator) = job_declarator_opt {
                        job_declarator
                            .start(
                                self.cancellation_token.clone(),
                                fallback_coordinator.clone(),
                                task_manager.clone(),
                            )
                            .await;
                    }

                    initial_channel_manager
                        .upstream_state
                        .set(UpstreamState::NoChannel);
                    _ = initial_channel_manager.allocate_tokens(2).await;
                }
                Err(e) => {
                    tracing::error!("Failed to initialize upstream: {:?}", e);
                    mode.set_solo_mining();
                }
            };
        }

        task_manager.spawn({
            let config = self.config.clone();
            let cancellation_token = self.cancellation_token.clone();
            let task_manager = task_manager.clone();
            let fallback_coordinator = fallback_coordinator.clone();
            #[cfg(feature = "iroh-transport")]
            let channel_manager_for_iroh = initial_channel_manager.clone();
            #[cfg(feature = "iroh-transport")]
            let iroh_admission = self.iroh_admission.clone();
            async move {
                if let Err(e) = initial_channel_manager
                    .start_downstream_server(
                        *config.authority_public_key(),
                        *config.authority_secret_key(),
                        config.cert_validity_sec(),
                        *config.listening_address(),
                        task_manager.clone(),
                        cancellation_token.clone(),
                        fallback_coordinator.clone(),
                        downstream_to_channel_manager_sender.clone(),
                        config.supported_extensions().to_vec(),
                        config.required_extensions().to_vec(),
                    )
                    .await
                {
                    tracing::error!(?e, "Downstream server task exited with error");
                    cancellation_token.cancel();
                }

                // Start iroh downstream listener if configured
                #[cfg(feature = "iroh-transport")]
                {
                    if let Some(iroh_config) = config.iroh_downstream() {
                        if iroh_config.enabled {
                            let cm_arc = std::sync::Arc::new(channel_manager_for_iroh);
                            if let Err(e) = cm_arc
                                .start_iroh_downstream_listener(
                                    *config.authority_public_key(),
                                    *config.authority_secret_key(),
                                    config.cert_validity_sec(),
                                    iroh_config,
                                    iroh_admission,
                                    task_manager,
                                    cancellation_token.clone(),
                                    fallback_coordinator,
                                    downstream_to_channel_manager_sender,
                                    config.supported_extensions().to_vec(),
                                    config.required_extensions().to_vec(),
                                )
                                .await
                            {
                                tracing::error!(?e, "Iroh downstream listener exited with error");
                                // Non-fatal: TCP listener still works
                            }
                        }
                    }
                }
            }
        });

        info!("Spawning status listener task...");
        let mut fallback_token = fallback_coordinator.token();
        const UPSTREAM_RETRY_INTERVAL_SECS: u64 = 60;

        loop {
            // Create a retry sleep that only resolves when we're in solo fallback
            // but configured for a pool/JD mode (i.e., we should be retrying).
            let retry_sleep = async {
                if mode.is_solo_mining() && !mode.is_config_solo_mining() {
                    tokio::time::sleep(Duration::from_secs(UPSTREAM_RETRY_INTERVAL_SECS)).await;
                } else {
                    // Never resolve — we're not in a fallback state that needs retrying
                    std::future::pending::<()>().await;
                }
            };

            tokio::select! {
                biased;

                _ = self.cancellation_token.cancelled() => {
                    break;
                }
                _ = fallback_token.cancelled() => {
                    warn!("Upstream/Job Declarator connection dropped — attempting reconnection...");

                    // trigger fallback and wait for all components to finish cleanup
                    fallback_coordinator.trigger_fallback_and_wait().await;
                    info!("All components finished fallback cleanup");

                    mode.set_solo_mining();
                    info!("Existing Upstream or JD instance taken out. Preparing fallback.");

                    // Create a fresh FallbackCoordinator for the reconnection attempt
                    fallback_coordinator = FallbackCoordinator::new();
                    fallback_token = fallback_coordinator.token();

                    // Recreate channels (old ones were closed during fallback)
                    let (channel_manager_to_upstream_sender_new, channel_manager_to_upstream_receiver_new) =
                        unbounded();
                    let (upstream_to_channel_manager_sender_new, upstream_to_channel_manager_receiver_new) =
                        unbounded();
                    let (channel_manager_to_jd_sender_new, channel_manager_to_jd_receiver_new) = unbounded();
                    let (jd_to_channel_manager_sender_new, jd_to_channel_manager_receiver_new) = unbounded();

                    let (downstream_to_channel_manager_sender_new, downstream_to_channel_manager_receiver_new) =
                        unbounded();

                    // Create a fresh channel_manager with new channels
                    let channel_manager = match ChannelManager::new(
                        self.config.clone(),
                        channel_manager_to_upstream_sender_new.clone(),
                        upstream_to_channel_manager_receiver_new.clone(),
                        channel_manager_to_jd_sender_new.clone(),
                        jd_to_channel_manager_receiver_new.clone(),
                        channel_manager_to_tp_sender.clone(),
                        tp_to_channel_manager_receiver.clone(),
                        downstream_to_channel_manager_receiver_new.clone(),
                        encoded_outputs.clone(),
                        self.config.supported_extensions().to_vec(),
                        self.config.required_extensions().to_vec(),
                        mode.clone(),
                        ehash_report_sender.clone(),
                    )
                    .await
                    {
                        Ok(channel_manager) => channel_manager,
                        Err(e) => {
                            error!(error = ?e, "Failed to initialize channel manager during fallback");
                            self.cancellation_token.cancel();
                            break;
                        }
                    };

                    channel_manager.clone()
                        .start(
                            self.cancellation_token.clone(),
                            fallback_coordinator.clone(),
                            task_manager.clone(),
                            miner_coinbase_outputs.clone(),
                        )
                        .await;

                    info!("Attempting to initialize Jd and upstream...");

                    match self
                        .initialize_jd(
                            &mut upstream_addresses,
                            channel_manager_to_upstream_receiver_new.clone(),
                            upstream_to_channel_manager_sender_new.clone(),
                            channel_manager_to_jd_receiver_new.clone(),
                            jd_to_channel_manager_sender_new.clone(),
                            self.cancellation_token.clone(),
                            fallback_coordinator.clone(),
                            mode.clone(),
                            task_manager.clone(),
                        )
                        .await
                    {
                        Ok((upstream, job_declarator_opt, user_identity)) => {
                            channel_manager.set_user_identity(user_identity);

                            upstream
                                .start(
                                    self.config.min_supported_version(),
                                    self.config.max_supported_version(),
                                    self.cancellation_token.clone(),
                                    fallback_coordinator.clone(),
                                    task_manager.clone(),
                                )
                                .await;

                            if let Some(job_declarator) = job_declarator_opt {
                                job_declarator
                                    .start(
                                        self.cancellation_token.clone(),
                                        fallback_coordinator.clone(),
                                        task_manager.clone(),
                                    )
                                    .await;
                            }

                            channel_manager
                                .upstream_state
                                .set(UpstreamState::NoChannel);

                            _ = channel_manager.allocate_tokens(2).await;
                        }
                        Err(e) => {
                            tracing::error!("Failed to initialize upstream: {:?}", e);
                            channel_manager
                                .upstream_state
                                .set(UpstreamState::SoloMining);
                            mode.set_solo_mining();
                            info!("Fallback to solo mining mode");
                        }
                    };

                    // Reinitialize monitoring server if configured
                    #[cfg(feature = "monitoring")]
                    if let Some(monitoring_addr) = self.config.monitoring_address() {
                        info!(
                            "Reinitializing monitoring server on http://{}",
                            monitoring_addr
                        );

                        let monitoring_server = match stratum_apps::monitoring::MonitoringServer::new(
                            monitoring_addr,
                            Some(Arc::new(channel_manager.clone())),
                            Some(Arc::new(channel_manager.clone())),
                            std::time::Duration::from_secs(
                                self.config.monitoring_cache_refresh_secs().map_or(15, |secs| secs),
                            ),
                        )
                        {
                            Ok(monitoring_server) => Some(monitoring_server),
                            Err(e) => {
                                error!(error = ?e, "Failed to initialize monitoring server");
                                None
                            }
                        };

                        if let Some(monitoring_server) = monitoring_server {
                            let cancellation_token_clone = self.cancellation_token.clone();
                            let fallback_coordinator_token = fallback_coordinator.token();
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

                            let fallback_coordinator_clone = fallback_coordinator.clone();
                            task_manager.spawn({
                                let cancellation_token = self.cancellation_token.clone();
                                async move {
                                    // we just spawned a new task that's relevant to fallback coordination
                                    // so register it with the fallback coordinator
                                    let fallback_handler = fallback_coordinator_clone.register();

                                    if let Err(e) = monitoring_server.run(shutdown_signal).await {
                                        error!("Monitoring server error: {:?}", e);
                                        cancellation_token.cancel();
                                    }

                                    // signal that this task has completed its cleanup
                                    // (no-op during normal shutdown, only matters during fallback)
                                    fallback_handler.done();
                                    info!("Monitoring server task exited and signaled fallback coordinator");
                                }
                            });
                        }
                    }

                    task_manager.spawn({
                        let config = self.config.clone();
                        let cancellation_token = self.cancellation_token.clone();
                        let task_manager = task_manager.clone();
                        let fallback_coordinator = fallback_coordinator.clone();
                        #[cfg(feature = "iroh-transport")]
                        let channel_manager_for_iroh = channel_manager.clone();
                        #[cfg(feature = "iroh-transport")]
                        let iroh_admission = self.iroh_admission.clone();
                        async move {
                            if let Err(e) = channel_manager
                                .start_downstream_server(
                                    *config.authority_public_key(),
                                    *config.authority_secret_key(),
                                    config.cert_validity_sec(),
                                    *config.listening_address(),
                                    task_manager.clone(),
                                    cancellation_token.clone(),
                                    fallback_coordinator.clone(),
                                    downstream_to_channel_manager_sender_new.clone(),
                                    config.supported_extensions().to_vec(),
                                    config.required_extensions().to_vec(),
                                )
                                .await {
                                    tracing::error!(?e, "Downstream server task exited with error");
                                    cancellation_token.cancel();
                                }

                            // Start iroh downstream listener if configured (fallback path)
                            #[cfg(feature = "iroh-transport")]
                            {
                                if let Some(iroh_config) = config.iroh_downstream() {
                                    if iroh_config.enabled {
                                        let cm_arc = std::sync::Arc::new(channel_manager_for_iroh);
                                        if let Err(e) = cm_arc
                                            .start_iroh_downstream_listener(
                                                *config.authority_public_key(),
                                                *config.authority_secret_key(),
                                                config.cert_validity_sec(),
                                                iroh_config,
                                                iroh_admission,
                                                task_manager,
                                                cancellation_token.clone(),
                                                fallback_coordinator,
                                                downstream_to_channel_manager_sender_new,
                                                config.supported_extensions().to_vec(),
                                                config.required_extensions().to_vec(),
                                            )
                                            .await
                                        {
                                            tracing::error!(?e, "Iroh downstream listener exited with error (fallback)");
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                _ = retry_sleep => {
                    info!(
                        "Periodic upstream retry: attempting to reconnect to pool (solo for {}s)...",
                        UPSTREAM_RETRY_INTERVAL_SECS
                    );

                    // Trigger the old fallback coordinator so tasks registered with it
                    // (e.g. the monitoring server) shut down and release their resources.
                    fallback_coordinator.trigger_fallback_and_wait().await;

                    // Create a fresh FallbackCoordinator for the reconnection attempt
                    fallback_coordinator = FallbackCoordinator::new();
                    fallback_token = fallback_coordinator.token();

                    // Recreate channels for the new attempt
                    let (channel_manager_to_upstream_sender_new, channel_manager_to_upstream_receiver_new) =
                        unbounded();
                    let (upstream_to_channel_manager_sender_new, upstream_to_channel_manager_receiver_new) =
                        unbounded();
                    let (channel_manager_to_jd_sender_new, channel_manager_to_jd_receiver_new) = unbounded();
                    let (jd_to_channel_manager_sender_new, jd_to_channel_manager_receiver_new) = unbounded();

                    let (downstream_to_channel_manager_sender_new, downstream_to_channel_manager_receiver_new) =
                        unbounded();

                    // Create a fresh channel_manager with new channels
                    let channel_manager = match ChannelManager::new(
                        self.config.clone(),
                        channel_manager_to_upstream_sender_new.clone(),
                        upstream_to_channel_manager_receiver_new.clone(),
                        channel_manager_to_jd_sender_new.clone(),
                        jd_to_channel_manager_receiver_new.clone(),
                        channel_manager_to_tp_sender.clone(),
                        tp_to_channel_manager_receiver.clone(),
                        downstream_to_channel_manager_receiver_new.clone(),
                        encoded_outputs.clone(),
                        self.config.supported_extensions().to_vec(),
                        self.config.required_extensions().to_vec(),
                        mode.clone(),
                        ehash_report_sender.clone(),
                    )
                    .await
                    {
                        Ok(channel_manager) => channel_manager,
                        Err(e) => {
                            error!(error = ?e, "Failed to initialize channel manager during retry");
                            // Stay in solo mode, will retry on next interval
                            continue;
                        }
                    };

                    channel_manager.clone()
                        .start(
                            self.cancellation_token.clone(),
                            fallback_coordinator.clone(),
                            task_manager.clone(),
                            miner_coinbase_outputs.clone(),
                        )
                        .await;

                    // Reset tried_or_flagged so upstreams can be retried
                    for entry in upstream_addresses.iter_mut() {
                        entry.tried_or_flagged = false;
                    }

                    match self
                        .initialize_jd(
                            &mut upstream_addresses,
                            channel_manager_to_upstream_receiver_new.clone(),
                            upstream_to_channel_manager_sender_new.clone(),
                            channel_manager_to_jd_receiver_new.clone(),
                            jd_to_channel_manager_sender_new.clone(),
                            self.cancellation_token.clone(),
                            fallback_coordinator.clone(),
                            mode.clone(),
                            task_manager.clone(),
                        )
                        .await
                    {
                        Ok((upstream, job_declarator_opt, user_identity)) => {
                            info!("Periodic retry: upstream reconnection successful!");
                            channel_manager.set_user_identity(user_identity);

                            upstream
                                .start(
                                    self.config.min_supported_version(),
                                    self.config.max_supported_version(),
                                    self.cancellation_token.clone(),
                                    fallback_coordinator.clone(),
                                    task_manager.clone(),
                                )
                                .await;

                            if let Some(job_declarator) = job_declarator_opt {
                                job_declarator
                                    .start(
                                        self.cancellation_token.clone(),
                                        fallback_coordinator.clone(),
                                        task_manager.clone(),
                                    )
                                    .await;
                            }

                            channel_manager
                                .upstream_state
                                .set(UpstreamState::NoChannel);

                            _ = channel_manager.allocate_tokens(2).await;

                            // Clone channel_manager before moving it into the spawn
                            // so monitoring reinit can reference it afterwards.
                            #[cfg(feature = "monitoring")]
                            let channel_manager_for_monitoring = channel_manager.clone();

                            // Spawn downstream server for this new channel_manager
                            task_manager.spawn({
                                let config = self.config.clone();
                                let cancellation_token = self.cancellation_token.clone();
                                let task_manager = task_manager.clone();
                                let fallback_coordinator = fallback_coordinator.clone();
                                #[cfg(feature = "iroh-transport")]
                                let channel_manager_for_iroh = channel_manager.clone();
                                #[cfg(feature = "iroh-transport")]
                                let iroh_admission = self.iroh_admission.clone();
                                async move {
                                    if let Err(e) = channel_manager
                                        .start_downstream_server(
                                            *config.authority_public_key(),
                                            *config.authority_secret_key(),
                                            config.cert_validity_sec(),
                                            *config.listening_address(),
                                            task_manager.clone(),
                                            cancellation_token.clone(),
                                            fallback_coordinator.clone(),
                                            downstream_to_channel_manager_sender_new.clone(),
                                            config.supported_extensions().to_vec(),
                                            config.required_extensions().to_vec(),
                                        )
                                        .await {
                                            tracing::error!(?e, "Downstream server task exited with error (retry)");
                                            cancellation_token.cancel();
                                        }

                                    #[cfg(feature = "iroh-transport")]
                                    {
                                        if let Some(iroh_config) = config.iroh_downstream() {
                                            if iroh_config.enabled {
                                                let cm_arc = std::sync::Arc::new(channel_manager_for_iroh);
                                                if let Err(e) = cm_arc
                                                    .start_iroh_downstream_listener(
                                                        *config.authority_public_key(),
                                                        *config.authority_secret_key(),
                                                        config.cert_validity_sec(),
                                                        iroh_config,
                                                        iroh_admission,
                                                        task_manager,
                                                        cancellation_token.clone(),
                                                        fallback_coordinator,
                                                        downstream_to_channel_manager_sender_new,
                                                        config.supported_extensions().to_vec(),
                                                        config.required_extensions().to_vec(),
                                                    )
                                                    .await
                                                {
                                                    tracing::error!(?e, "Iroh downstream listener exited with error (retry)");
                                                }
                                            }
                                        }
                                    }
                                }
                            });
                            // Reinitialize monitoring server if configured
                            #[cfg(feature = "monitoring")]
                            if let Some(monitoring_addr) = self.config.monitoring_address() {
                                info!(
                                    "Reinitializing monitoring server on http://{}",
                                    monitoring_addr
                                );

                                let monitoring_server = match stratum_apps::monitoring::MonitoringServer::new(
                                    monitoring_addr,
                                    Some(Arc::new(channel_manager_for_monitoring.clone())),
                                    Some(Arc::new(channel_manager_for_monitoring.clone())),
                                    std::time::Duration::from_secs(
                                        self.config.monitoring_cache_refresh_secs().map_or(15, |secs| secs),
                                    ),
                                )
                                {
                                    Ok(monitoring_server) => Some(monitoring_server),
                                    Err(e) => {
                                        error!(error = ?e, "Failed to initialize monitoring server");
                                        None
                                    }
                                };

                                if let Some(monitoring_server) = monitoring_server {
                                    let cancellation_token_clone = self.cancellation_token.clone();
                                    let fallback_coordinator_token = fallback_coordinator.token();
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

                                    let fallback_coordinator_clone = fallback_coordinator.clone();
                                    task_manager.spawn({
                                        let cancellation_token = self.cancellation_token.clone();
                                        async move {
                                            let fallback_handler = fallback_coordinator_clone.register();

                                            if let Err(e) = monitoring_server.run(shutdown_signal).await {
                                                error!("Monitoring server error: {:?}", e);
                                                cancellation_token.cancel();
                                            }

                                            fallback_handler.done();
                                            info!("Monitoring server task exited and signaled fallback coordinator");
                                        }
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            info!(
                                "Periodic retry: upstream reconnection failed ({:?}), will retry in {}s",
                                e, UPSTREAM_RETRY_INTERVAL_SECS
                            );
                            // Stay in solo mode — the next loop iteration will sleep again
                        }
                    };
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("Ctrl+C received — initiating graceful shutdown...");
                    self.cancellation_token.cancel();
                    break;
                }
            }
        }

        if let Some(bitcoin_core_sv2_cancellation_token) = bitcoin_core_sv2_cancellation_token {
            bitcoin_core_sv2_cancellation_token.cancel();
        }

        if let Some(bitcoin_core_sv2_join_handle) = bitcoin_core_sv2_join_handle {
            info!("Waiting for BitcoinCoreSv2TDP dedicated thread to shutdown...");
            match bitcoin_core_sv2_join_handle.join() {
                Ok(_) => info!("BitcoinCoreSv2TDP dedicated thread shutdown complete."),
                Err(e) => error!("BitcoinCoreSv2TDP dedicated thread error: {e:?}"),
            }
        }

        warn!(
            "Graceful shutdown: waiting {} seconds for tasks to finish",
            GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS
        );
        match tokio::time::timeout(
            std::time::Duration::from_secs(GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS),
            task_manager.join_all(),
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
                task_manager.abort_all().await;
                info!("Joining aborted tasks...");
                task_manager.join_all().await;
                warn!("Forced shutdown complete");
            }
        }
        self.shutdown_notify.notify_waiters();
        self.is_alive.store(false, Ordering::Relaxed);
        info!("JD Client shutdown complete.");
    }

    pub async fn shutdown(&self) {
        if !self.is_alive.load(Ordering::Relaxed) {
            return;
        }
        // The Notified future is guaranteed to receive wakeups from notify_waiters()
        // as soon as it has been created, even if it has not yet been polled.
        let notified = self.shutdown_notify.notified();
        self.cancellation_token.cancel();
        notified.await;
    }

    /// Initializes an upstream pool + JD connection pair.
    #[allow(clippy::too_many_arguments)]
    pub async fn initialize_jd(
        &self,
        upstreams: &mut [UpstreamEntry],
        channel_manager_to_upstream_receiver: Receiver<Sv2Frame>,
        upstream_to_channel_manager_sender: Sender<Sv2Frame>,
        channel_manager_to_jd_receiver: Receiver<JobDeclaration<'static>>,
        jd_to_channel_manager_sender: Sender<JobDeclaration<'static>>,
        cancellation_token: CancellationToken,
        fallback_coordinator: FallbackCoordinator,
        mode: JDMode,
        task_manager: Arc<TaskManager>,
    ) -> Result<(Upstream, Option<JobDeclarator>, String), JDCErrorKind> {
        const MAX_RETRIES: usize = 3;
        let upstream_len = upstreams.len();
        for (i, upstream_entry) in upstreams.iter_mut().enumerate() {
            info!(
                "Trying upstream {} of {}: pool={}:{}, jds={}:{}",
                i + 1,
                upstream_len,
                upstream_entry.pool_host,
                upstream_entry.pool_port,
                upstream_entry.jds_host.as_deref().unwrap_or("none"),
                upstream_entry.jds_port.map(|p| p.to_string()).unwrap_or_else(|| "none".to_string()),
            );

            tokio::select! {
                biased;
                _ = cancellation_token.cancelled() => {
                    info!("Shutdown requested while waiting to initialize upstream, aborting retries");
                    return Err(JDCErrorKind::CouldNotInitiateSystem);
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }

            if upstream_entry.tried_or_flagged {
                info!(
                    "Upstream previously marked as malicious, skipping initial attempt warnings."
                );
                continue;
            }

            for attempt in 1..=MAX_RETRIES {
                if cancellation_token.is_cancelled() {
                    info!(
                        "Shutdown requested before upstream connection attempt, aborting retries"
                    );
                    return Err(JDCErrorKind::CouldNotInitiateSystem);
                }

                info!("Connection attempt {}/{}...", attempt, MAX_RETRIES);

                match try_initialize_single(
                    upstream_entry,
                    upstream_to_channel_manager_sender.clone(),
                    channel_manager_to_upstream_receiver.clone(),
                    jd_to_channel_manager_sender.clone(),
                    channel_manager_to_jd_receiver.clone(),
                    cancellation_token.clone(),
                    fallback_coordinator.clone(),
                    mode.clone(),
                    task_manager.clone(),
                    &self.config,
                )
                .await
                {
                    Ok((upstream, jd_opt)) => {
                        upstream_entry.tried_or_flagged = true;
                        return Ok((upstream, jd_opt, upstream_entry.user_identity.clone()));
                    }
                    Err(e) => {
                        tracing::error!("Upstream and JDS connection terminated");

                        tokio::select! {
                            biased;
                            _ = cancellation_token.cancelled() => {
                                info!("Shutdown requested after upstream initialization failure, aborting retries");
                                return Err(JDCErrorKind::CouldNotInitiateSystem);
                            }
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }

                        warn!(
                            "Attempt {}/{} failed for pool={}:{}, jds={}:{}: {:?}",
                            attempt,
                            MAX_RETRIES,
                            upstream_entry.pool_host,
                            upstream_entry.pool_port,
                            upstream_entry.jds_host.as_deref().unwrap_or("none"),
                            upstream_entry.jds_port.map(|p| p.to_string()).unwrap_or_else(|| "none".to_string()),
                            e
                        );
                        if attempt == MAX_RETRIES {
                            warn!(
                                "Max retries reached for pool={}:{}, jds={}:{}, moving to next upstream",
                                upstream_entry.pool_host,
                                upstream_entry.pool_port,
                                upstream_entry.jds_host.as_deref().unwrap_or("none"),
                                upstream_entry.jds_port.map(|p| p.to_string()).unwrap_or_else(|| "none".to_string()),
                            );
                        }
                    }
                }
            }
            upstream_entry.tried_or_flagged = true;
        }

        tracing::error!("All upstreams failed after {} retries each", MAX_RETRIES);
        Err(JDCErrorKind::CouldNotInitiateSystem)
    }
}

// Attempts to initialize a single upstream (pool + JDS pair).
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), hotpath::measure)]
async fn try_initialize_single(
    upstream_entry: &UpstreamEntry,
    upstream_to_channel_manager_sender: Sender<Sv2Frame>,
    channel_manager_to_upstream_receiver: Receiver<Sv2Frame>,
    jd_to_channel_manager_sender: Sender<JobDeclaration<'static>>,
    channel_manager_to_jd_receiver: Receiver<JobDeclaration<'static>>,
    cancellation_token: CancellationToken,
    fallback_coordinator: FallbackCoordinator,
    mode: JDMode,
    task_manager: Arc<TaskManager>,
    config: &JobDeclaratorClientConfig,
) -> Result<(Upstream, Option<JobDeclarator>), JDCErrorKind> {
    info!("Upstream connection in-progress at initialize single");
    let upstream = Upstream::new(
        upstream_entry,
        upstream_to_channel_manager_sender,
        channel_manager_to_upstream_receiver,
        cancellation_token.clone(),
        fallback_coordinator.clone(),
        task_manager.clone(),
        config.required_extensions().to_vec(),
    )
    .await
    .map_err(|error| error.kind)?;

    info!("Upstream connection done at initialize single");

    // In PoolMining mode (or when no JDS address is configured), the pool handles
    // job declaration — skip connecting to JDS entirely.
    if mode.is_config_pool_mining() || upstream_entry.jds_host.is_none() {
        info!("PoolMining mode or no JDS configured — skipping JobDeclarator connection");
        return Ok((upstream, None));
    }

    let job_declarator = JobDeclarator::new(
        upstream_entry,
        jd_to_channel_manager_sender,
        channel_manager_to_jd_receiver,
        cancellation_token,
        fallback_coordinator,
        mode,
        task_manager.clone(),
    )
    .await
    .map_err(|error| error.kind)?;

    Ok((upstream, Some(job_declarator)))
}

impl Drop for JobDeclaratorClient {
    fn drop(&mut self) {
        info!("JobDeclaratorClient dropped");
        self.cancellation_token.cancel();
    }
}
