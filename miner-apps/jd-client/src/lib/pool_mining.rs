//! PoolMining mode initialization.
//!
//! Connects to an upstream pool using only the Mining Protocol (no JDS).

use std::sync::Arc;

use async_channel::{Receiver, Sender};
use stratum_apps::bitcoin_core_sv2::CancellationToken;
use stratum_apps::{
    fallback_coordinator::FallbackCoordinator,
    task_manager::TaskManager,
    utils::types::{InboundFrame, OutboundFrame},
};

use crate::{error::JDCErrorKind, upstream::Upstream, utils::UpstreamEntry};

/// Initialize pool-mining mode: connect upstream pool only, no JDS.
///
/// Returns the Upstream handle on success. The caller starts the upstream
/// task and processes downstream connections.
pub async fn initialize_upstream(
    upstream_entry: &UpstreamEntry,
    upstream_to_channel_manager_sender: Sender<InboundFrame>,
    channel_manager_to_upstream_receiver: Receiver<OutboundFrame>,
    cancellation_token: CancellationToken,
    fallback_coordinator: FallbackCoordinator,
    task_manager: Arc<TaskManager>,
    required_extensions: Vec<u16>,
) -> Result<Upstream, JDCErrorKind> {
    // Create Upstream::new() — same as try_initialize_single but WITHOUT JobDeclarator::new()
    let upstream = Upstream::new(
        upstream_entry,
        upstream_to_channel_manager_sender,
        channel_manager_to_upstream_receiver,
        cancellation_token,
        fallback_coordinator,
        task_manager,
        required_extensions,
    )
    .await
    .map_err(|error| error.kind)?;

    Ok(upstream)
}
