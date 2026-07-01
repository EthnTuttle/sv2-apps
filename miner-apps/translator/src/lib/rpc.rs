//! Inbound ehash RPC handler for the Translator.
//!
//! Accepts connections on ALPN `/ehash/rpc/1` and responds to:
//! - `get_status` — returns TranslatorStatus JSON
//! - `get_config` — returns the SV1 listen address as JSON

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use stratum_apps::network_helpers::iroh::Endpoint;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

pub const ALPN_EHASH_RPC_V1: &[u8] = b"/ehash/rpc/1";

/// Configuration needed by the RPC handler.
#[derive(Clone)]
pub struct RpcConfig {
    pub sv1_listen_host: String,
    pub sv1_listen_port: u16,
    pub connected_miners: Arc<AtomicU32>,
    pub upstream_connected: Arc<AtomicBool>,
}

/// Run the RPC accept loop. Spawns a task per incoming connection.
/// Returns when the cancellation token is cancelled.
pub async fn run_rpc_handler(
    endpoint: Endpoint,
    config: RpcConfig,
    start_time: std::time::Instant,
    cancellation_token: CancellationToken,
) {
    info!(
        "[ehash-rpc] RPC handler started, accepting on ALPN {:?}",
        std::str::from_utf8(ALPN_EHASH_RPC_V1).unwrap_or("?")
    );

    loop {
        tokio::select! {
            biased;
            _ = cancellation_token.cancelled() => {
                info!("[ehash-rpc] RPC handler shutting down");
                return;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    info!("[ehash-rpc] Endpoint closed, RPC handler exiting");
                    return;
                };

                let config = config.clone();
                let start = start_time;
                tokio::spawn(async move {
                    // Complete the QUIC handshake first, then dispatch.
                    let connection = match incoming.await {
                        Ok(conn) => conn,
                        Err(e) => {
                            debug!("[ehash-rpc] QUIC handshake failed: {e}");
                            return;
                        }
                    };
                    if let Err(e) = handle_connection(connection, &config, start).await {
                        debug!("[ehash-rpc] Connection handler error: {e}");
                    }
                });
            }
        }
    }
}

/// Handle a single RPC connection after the QUIC handshake has completed.
async fn handle_connection(
    connection: iroh::endpoint::Connection,
    config: &RpcConfig,
    start_time: std::time::Instant,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Check ALPN — only handle our RPC protocol
    let alpn = connection.alpn();
    if alpn != ALPN_EHASH_RPC_V1 {
        debug!(
            "[ehash-rpc] Ignoring connection with ALPN {:?}",
            std::str::from_utf8(alpn).unwrap_or("?")
        );
        return Ok(());
    }

    let (mut send, mut recv) = connection.accept_bi().await?;

    // Read the request (up to 1KB)
    let request = recv.read_to_end(1024).await?;

    let response = match request.as_slice() {
        b"get_status" => {
            let status = serde_json::json!({
                "connected_miners": config.connected_miners.load(Ordering::Relaxed),
                "upstream_connected": config.upstream_connected.load(Ordering::Relaxed),
                "uptime_secs": start_time.elapsed().as_secs(),
            });
            serde_json::to_vec(&status)?
        }
        b"get_config" => {
            let config_resp = serde_json::json!({
                "host": config.sv1_listen_host,
                "port": config.sv1_listen_port,
            });
            serde_json::to_vec(&config_resp)?
        }
        other => {
            warn!(
                "[ehash-rpc] Unknown RPC request: {:?}",
                String::from_utf8_lossy(other)
            );
            let err = serde_json::json!({"error": "unknown request"});
            serde_json::to_vec(&err)?
        }
    };

    send.write_all(&response).await?;
    send.finish()?;

    Ok(())
}
