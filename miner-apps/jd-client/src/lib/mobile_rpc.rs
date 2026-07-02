//! Inbound ehash RPC handler for the JDC daemon.
//! Serves mobile companion app queries on ALPN /ehash/rpc/1.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use bitcoin_core_sv2::template_distribution_protocol::CancellationToken;
use stratum_apps::network_helpers::iroh::Endpoint;
use tracing::{debug, info, warn};

pub const ALPN_EHASH_RPC_V1: &[u8] = b"/ehash/rpc/1";

#[derive(Clone)]
pub struct MobileRpcConfig {
    pub is_mining: Arc<AtomicBool>,
    pub hashrate_hps: Arc<AtomicU64>,
    pub shares_submitted: Arc<AtomicU64>,
    pub shares_accepted: Arc<AtomicU64>,
    pub upstream_name: String,
    pub mode: String,
}

pub async fn run_mobile_rpc_handler(
    endpoint: Endpoint,
    config: MobileRpcConfig,
    start_time: std::time::Instant,
    cancellation_token: CancellationToken,
) {
    info!(
        "[ehash-mobile-rpc] JDC mobile RPC handler started, accepting on ALPN {:?}",
        std::str::from_utf8(ALPN_EHASH_RPC_V1).unwrap_or("?")
    );

    loop {
        tokio::select! {
            biased;
            _ = cancellation_token.cancelled() => {
                info!("[ehash-mobile-rpc] Shutting down");
                return;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    info!("[ehash-mobile-rpc] Endpoint closed");
                    return;
                };
                let config = config.clone();
                let start = start_time;
                tokio::spawn(async move {
                    let connection = match incoming.await {
                        Ok(conn) => conn,
                        Err(e) => {
                            debug!("[ehash-mobile-rpc] QUIC handshake failed: {e}");
                            return;
                        }
                    };
                    if let Err(e) = handle_mobile_request(connection, &config, start).await {
                        debug!("[ehash-mobile-rpc] Handler error: {e}");
                    }
                });
            }
        }
    }
}

async fn handle_mobile_request(
    connection: iroh::endpoint::Connection,
    config: &MobileRpcConfig,
    start_time: std::time::Instant,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let alpn = connection.alpn();
    if alpn != ALPN_EHASH_RPC_V1 {
        return Ok(());
    }

    let (mut send, mut recv) = connection.accept_bi().await?;
    let request = recv.read_to_end(1024).await?;

    let response = match request.as_slice() {
        b"get_mining_status" => {
            let hashrate = f64::from_bits(config.hashrate_hps.load(Ordering::Relaxed));
            serde_json::json!({
                "is_mining": config.is_mining.load(Ordering::Relaxed),
                "hashrate_hps": hashrate,
                "shares_submitted": config.shares_submitted.load(Ordering::Relaxed),
                "shares_accepted": config.shares_accepted.load(Ordering::Relaxed),
                "uptime_secs": start_time.elapsed().as_secs(),
                "upstream": config.upstream_name,
                "mode": config.mode,
                "active_channels": 1_u32,
            })
        }
        b"get_tokens" => {
            serde_json::json!({
                "total_ehash": 0_u64,
                "tranches": [],
                "estimated_sats": 0_u64,
            })
        }
        b"health" => {
            serde_json::json!({
                "service": "jdc",
                "healthy": true,
                "uptime_secs": start_time.elapsed().as_secs(),
                "version": env!("CARGO_PKG_VERSION"),
            })
        }
        other => {
            warn!(
                "[ehash-mobile-rpc] Unknown RPC request: {:?}",
                String::from_utf8_lossy(other)
            );
            serde_json::json!({"error": "unknown request"})
        }
    };

    send.write_all(&serde_json::to_vec(&response)?).await?;
    send.finish()?;
    Ok(())
}
