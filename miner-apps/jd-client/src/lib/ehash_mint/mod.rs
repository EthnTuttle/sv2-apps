//! ehash-mint client module.
//!
//! This module handles communication with the ehash-mint daemon for ecash
//! token issuance based on mining shares.
//!
//! # Design
//! - Non-blocking: Share data sent through async channel to dedicated task
//! - Fire-and-forget: No acknowledgment from mint, shares already validated by pool
//! - Dedicated task handles Noise connection and message framing
//!
//! # Message Format
//! - ShareReport (0x00): Regular share (73 bytes)
//! - BlockFoundReport (0x01): Share that found a block (73 bytes)
//! - RegisterChannelPubkey (0x02): Register hpub for a channel (37 bytes)
//! - Share reports contain: pubkey(33) + share_hash(32) + difficulty_ratio(8)
//!
//! # Structured Logging
//! Key events are logged as JSON for easy parsing in integration tests:
//! - `ehash.report.queued` - Report entered channel
//! - `ehash.report.sent` - Report sent to mint
//! - `ehash.report.buffered` - Report buffered (connection down)
//! - `ehash.connection.established` - Noise connection succeeded
//! - `ehash.connection.failed` - Connection attempt failed
//! - `ehash.fallback.written` - Report written to fallback file
//! - `ehash.pubkey.registered` - RegisterChannelPubkey processed

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc::{
    channel as mpsc_channel, error::TryRecvError, Receiver as MpscReceiver, Sender as MpscSender,
};
use ehash_core::EhashPubkey;
use ehash_sv2::{
    binary_sv2::{CompressedPubKey, U256},
    BlockFoundReport, ChainTipUpdate, EhashMessage,
    ShareReport,
};
use ehash_sv2::parsers_sv2::IsSv2Message;
use stratum_apps::{
    custom_mutex::Mutex,
    key_utils::Secp256k1PublicKey,
    network_helpers::noise_stream::{NoiseTcpReadHalf, NoiseTcpWriteHalf},
    stratum_core::{
        bitcoin::ScriptBuf, buffer_sv2::Slice, codec_sv2::HandshakeRole,
        framing_sv2::framing::Sv2Frame, noise_sv2::Initiator,
    },
};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, oneshot};
use tracing::{debug, error, info, warn};

use crate::config::EhashMintConfig;

/// Get current Unix timestamp in seconds.
fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Log a structured JSON event for ehash integration testing.
macro_rules! ehash_log {
    ($event:expr, $($key:tt : $value:expr),* $(,)?) => {
        {
            let json = serde_json::json!({
                "event": $event,
                "ts": unix_timestamp(),
                $($key: $value),*
            });
            info!(target: "ehash_json", "{}", json);
        }
    };
}

/// Maximum number of reports to buffer when connection is down.
const MAX_BUFFER_SIZE: usize = 10000;

/// Initial retry delay in milliseconds.
const INITIAL_RETRY_DELAY_MS: u64 = 1000;

/// Maximum retry delay in milliseconds.
const MAX_RETRY_DELAY_MS: u64 = 5000;

/// How long to wait with full buffer before starting file fallback.
const FILE_FALLBACK_AFTER_SECS: u64 = 30;

/// Default fallback log file path.
const DEFAULT_FALLBACK_LOG_PATH: &str = "/tmp/ehash-reports-fallback.log";

/// Timeout for TCP writes to the mint daemon. Prevents the select loop from
/// hanging permanently on a half-open connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Channel ID type (downstream_id, channel_id).
pub type ChannelKey = (usize, u32);

/// Stores the mapping of channel → ehash pubkey.
#[derive(Debug, Clone, Default)]
pub struct EhashPubkeyStore {
    /// Maps (downstream_id, channel_id) → EhashPubkey
    pubkeys: HashMap<ChannelKey, EhashPubkey>,
}

impl EhashPubkeyStore {
    /// Create a new empty store.
    pub fn new() -> Self {
        Self {
            pubkeys: HashMap::new(),
        }
    }

    /// Store a pubkey for a channel.
    pub fn insert(&mut self, downstream_id: usize, channel_id: u32, pubkey: EhashPubkey) {
        let key = (downstream_id, channel_id);
        debug!(
            downstream_id,
            channel_id,
            pubkey = %pubkey,
            "Stored ehash pubkey for channel"
        );
        self.pubkeys.insert(key, pubkey);
    }

    /// Get a pubkey for a channel.
    pub fn get(&self, downstream_id: usize, channel_id: u32) -> Option<&EhashPubkey> {
        self.pubkeys.get(&(downstream_id, channel_id))
    }

    /// Remove a pubkey for a channel.
    pub fn remove(&mut self, downstream_id: usize, channel_id: u32) -> Option<EhashPubkey> {
        self.pubkeys.remove(&(downstream_id, channel_id))
    }

    /// Remove all pubkeys for a downstream.
    pub fn remove_downstream(&mut self, downstream_id: usize) {
        self.pubkeys.retain(|(did, _), _| *did != downstream_id);
    }

    /// Get number of stored pubkeys.
    pub fn len(&self) -> usize {
        self.pubkeys.len()
    }

    /// Check if store is empty.
    pub fn is_empty(&self) -> bool {
        self.pubkeys.is_empty()
    }
}

/// Data for a share report to send to ehash-mint.
///
/// This is the internal representation sent through the async channel.
/// The dedicated task converts this to the wire format (ShareReport or BlockFoundReport).
#[derive(Debug, Clone)]
pub struct ShareReportData {
    /// Miner's ehash pubkey (33 bytes compressed)
    pub pubkey: [u8; 33],
    /// Unique share identifier (32 bytes) - the SHA256d hash from share validation
    pub share_hash: [u8; 32],
    /// Actual difficulty ratio: network_target / share_hash (how lucky this hash was)
    pub difficulty_ratio: f64,
    /// Whether this share found a block
    pub block_found: bool,
}

/// Data for a chain tip update to send to ehash-mint.
///
/// Sent when JDC receives SetNewPrevHash from the Template Provider,
/// allowing the mint to track block confirmations for keyset lifecycle.
#[derive(Debug, Clone)]
pub struct ChainTipUpdateData {
    /// Previous block hash (32 bytes) - the new chain tip
    pub prev_hash: [u8; 32],
    /// Absolute Bitcoin block height of the new chain tip, decoded from the
    /// BIP34 commitment in the template's coinbase prefix.
    ///
    /// `ehash_sv2::HEIGHT_UNKNOWN` (0) when it could not be derived.
    pub height: u64,
    /// Compact target (nBits) of the new chain tip, from `SetNewPrevHash.n_bits`.
    ///
    /// The mint uses this to detect difficulty retargets and rotate keysets so
    /// that shares from different difficulty epochs never share a payout pool.
    pub n_bits: u32,
}

/// Message types that can be sent to ehash-mint.
#[derive(Debug, Clone)]
pub enum MintMessage {
    /// Share report (regular or block found)
    ShareReport(ShareReportData),
    /// Chain tip update (new block on chain)
    ChainTipUpdate(ChainTipUpdateData),
}

/// Share data pending hpub registration.
///
/// When a share arrives for a channel that doesn't have a registered hpub yet,
/// we buffer the share data here until `RegisterChannelPubkey` arrives.
#[derive(Debug, Clone)]
pub struct PendingShareData {
    /// Unique share identifier (32 bytes) - the SHA256d hash from share validation
    pub share_hash: [u8; 32],
    /// Actual difficulty ratio: network_target / share_hash (how lucky this hash was)
    pub difficulty_ratio: f64,
    /// Whether this share found a block
    pub block_found: bool,
}

impl PendingShareData {
    /// Convert to ShareReportData with the given pubkey.
    pub fn to_report(&self, pubkey: &EhashPubkey) -> ShareReportData {
        let mut pubkey_bytes = [0u8; 33];
        pubkey_bytes.copy_from_slice(pubkey.as_bytes());
        ShareReportData {
            pubkey: pubkey_bytes,
            share_hash: self.share_hash,
            difficulty_ratio: self.difficulty_ratio,
            block_found: self.block_found,
        }
    }
}

/// Buffered shares for a channel awaiting hpub registration.
#[derive(Debug)]
pub struct PendingChannelShares {
    /// Buffered shares
    pub shares: Vec<PendingShareData>,
    /// Deadline for receiving RegisterChannelPubkey (after this, disconnect)
    pub deadline: Instant,
}

impl PendingChannelShares {
    /// Create a new pending channel shares buffer with the given timeout.
    pub fn new(timeout_secs: u64) -> Self {
        Self {
            shares: Vec::new(),
            deadline: Instant::now() + Duration::from_secs(timeout_secs),
        }
    }

    /// Check if the deadline has passed.
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// Add a share to the buffer.
    pub fn push(&mut self, share: PendingShareData) {
        self.shares.push(share);
    }
}

/// Data for a RegisterChannelPubkey message received from downstream.
///
/// This is sent from the downstream handler to the channel manager when
/// a translator sends a RegisterChannelPubkey message after mining.authorize.
#[derive(Debug, Clone)]
pub struct RegisterChannelPubkeyData {
    /// The downstream connection ID
    pub downstream_id: usize,
    /// The channel ID to associate with this pubkey
    pub channel_id: u32,
    /// The miner's ehash pubkey (33 bytes compressed)
    pub pubkey: EhashPubkey,
}

/// A sender for mint messages that can be either active (sends to mint) or inactive (no-op).
///
/// This allows the share validation code to always call `try_send()` without checking
/// if ehash-mint is configured.
#[derive(Clone)]
pub enum MintMessageSender {
    /// Active sender - forwards messages to the ehash-mint task
    Active(MpscSender<MintMessage>),
    /// Inactive sender - discards messages (ehash-mint not configured)
    Inactive,
}

impl MintMessageSender {
    /// Send a share report (non-blocking).
    ///
    /// If ehash-mint is not configured (Inactive), this is a no-op.
    /// If the channel is full, logs an error and drops the report.
    pub fn try_send_share(&self, report: ShareReportData) {
        match self {
            MintMessageSender::Active(sender) => {
                let capacity = sender.capacity();
                match sender.try_send(MintMessage::ShareReport(report)) {
                    Ok(()) => {
                        info!(
                            channel_capacity = capacity,
                            "ehash mint: share queued (try_send Ok)"
                        );
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(MintMessage::ShareReport(report))) => {
                        let share_hash = hex::encode(&report.share_hash[..8]);
                        error!(
                            share_hash = %share_hash,
                            "ehash-mint channel full, dropping share report"
                        );
                        ehash_log!("ehash.channel.full",
                            "share_hash": share_hash,
                            "block_found": report.block_found
                        );
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        error!("ehash-mint channel full, dropping message");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        error!("ehash-mint channel closed");
                    }
                }
            }
            MintMessageSender::Inactive => {}
        }
    }

    /// Send a chain tip update (non-blocking).
    ///
    /// If ehash-mint is not configured (Inactive), this is a no-op.
    /// If the channel is full, logs a warning and drops the update (less critical than shares).
    pub fn try_send_chain_tip(&self, update: ChainTipUpdateData) {
        match self {
            MintMessageSender::Active(sender) => {
                match sender.try_send(MintMessage::ChainTipUpdate(update)) {
                    Ok(()) => {
                        debug!("Chain tip update queued for ehash-mint");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        warn!("ehash-mint channel full, dropping chain tip update");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        error!("ehash-mint channel closed");
                    }
                }
            }
            MintMessageSender::Inactive => {}
        }
    }
}

/// Backwards compatible alias for ShareReportSender
pub type ShareReportSender = MintMessageSender;

/// ehash-mint client that sends share reports and chain tip updates.
///
/// Messages are sent through an async channel to a dedicated task,
/// ensuring the mining hot path is not blocked by network I/O.
pub struct EhashMintClient {
    /// Configuration
    config: EhashMintConfig,
    /// Sender channel for mint messages (non-blocking)
    message_sender: MpscSender<MintMessage>,
    /// Pubkey store (shared with channel manager)
    pubkey_store: Arc<Mutex<EhashPubkeyStore>>,
}

impl EhashMintClient {
    /// Create a new ehash-mint client.
    ///
    /// Returns None if ehash-mint is not configured.
    ///
    /// # Arguments
    /// * `config` - ehash-mint configuration
    ///
    /// # Returns
    /// A tuple of (client, receiver) where the receiver is passed to the dedicated task.
    pub fn new(config: &EhashMintConfig) -> Option<(Self, MpscReceiver<MintMessage>)> {
        if !config.is_configured() {
            info!("ehash-mint integration disabled (not configured)");
            return None;
        }

        // Bounded channel to provide backpressure if mint connection is slow
        // Channel size of 10000 provides buffer for ~10 seconds at 1000 shares/sec
        let (message_sender, message_receiver) = mpsc_channel(10000);
        let pubkey_store = Arc::new(Mutex::new(EhashPubkeyStore::new()));

        let client = Self {
            config: config.clone(),
            message_sender,
            pubkey_store,
        };

        info!(
            address = ?config.socket_addr(),
            "ehash-mint client created"
        );

        Some((client, message_receiver))
    }

    /// Get a reference to the pubkey store for use by channel manager.
    pub fn pubkey_store(&self) -> Arc<Mutex<EhashPubkeyStore>> {
        Arc::clone(&self.pubkey_store)
    }

    /// Get a sender for submitting messages to the mint.
    ///
    /// This sender can be cloned and used from multiple places.
    pub fn message_sender(&self) -> MintMessageSender {
        MintMessageSender::Active(self.message_sender.clone())
    }

    /// Get a sender for submitting share reports.
    ///
    /// Alias for message_sender() for backwards compatibility.
    pub fn report_sender(&self) -> ShareReportSender {
        self.message_sender()
    }

    /// Get the mint socket address if configured.
    pub fn socket_addr(&self) -> Option<std::net::SocketAddr> {
        self.config.socket_addr()
    }
}

/// Start the dedicated task that handles mint communication.
///
/// This task:
/// 1. Receives messages (share reports, chain tip updates) from the async channel
/// 2. Connects to ehash-mint over Noise-encrypted TCP
/// 3. Reads the `MintConnectionSetup` message on first connect
/// 4. Sends ShareReport, BlockFoundReport, or ChainTipUpdate messages
///
/// Returns a [`oneshot::Receiver`] that resolves with the coinbase [`ScriptBuf`] received
/// from the mint on the first successful connection. The caller should await this before
/// constructing coinbase outputs.
///
/// The task runs until the shutdown signal is received or the channel is closed.
pub fn start_mint_task(
    config: EhashMintConfig,
    message_receiver: MpscReceiver<MintMessage>,
    shutdown: broadcast::Receiver<()>,
) -> oneshot::Receiver<ScriptBuf> {
    let (script_tx, script_rx) = oneshot::channel();
    tokio::spawn(async move {
        run_mint_task(config, message_receiver, shutdown, Some(script_tx)).await;
    });
    script_rx
}

/// Connection state for the mint task.
enum ConnectionState {
    /// Not connected, will attempt to connect.
    Disconnected,
    /// Connected with write half of the stream.
    Connected(NoiseTcpWriteHalf<EhashMessage<'static>>),
}

/// State for tracking file fallback.
struct FallbackState {
    /// When the buffer became full with connection down.
    buffer_full_since: Option<Instant>,
    /// Whether we're currently writing to fallback file.
    using_fallback: bool,
    /// Path to the fallback log file.
    fallback_path: PathBuf,
    /// Number of reports written to fallback file.
    fallback_count: u64,
}

impl FallbackState {
    fn new(fallback_path: Option<PathBuf>) -> Self {
        Self {
            buffer_full_since: None,
            using_fallback: false,
            fallback_path: fallback_path
                .unwrap_or_else(|| PathBuf::from(DEFAULT_FALLBACK_LOG_PATH)),
            fallback_count: 0,
        }
    }

    /// Check if we should start using fallback file.
    fn should_use_fallback(&self, buffer_full: bool, connected: bool) -> bool {
        if connected {
            return false;
        }
        if !buffer_full {
            return false;
        }
        if let Some(since) = self.buffer_full_since {
            since.elapsed() > Duration::from_secs(FILE_FALLBACK_AFTER_SECS)
        } else {
            false
        }
    }

    /// Update buffer full tracking.
    fn update_buffer_full(&mut self, buffer_full: bool) {
        if buffer_full {
            if self.buffer_full_since.is_none() {
                self.buffer_full_since = Some(Instant::now());
            }
        } else {
            self.buffer_full_since = None;
            if self.using_fallback {
                info!(
                    fallback_count = self.fallback_count,
                    "Connection restored, stopping fallback file writes"
                );
                self.using_fallback = false;
            }
        }
    }

    /// Write a report to the fallback file.
    fn write_to_fallback(&mut self, report: &ShareReportData) -> Result<(), std::io::Error> {
        if !self.using_fallback {
            self.using_fallback = true;
            warn!(
                path = %self.fallback_path.display(),
                "Buffer full and connection down too long, writing to fallback file"
            );
        }

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.fallback_path)?;

        // Write as JSON line
        let json = serde_json::json!({
            "pubkey": hex::encode(&report.pubkey),
            "share_hash": hex::encode(&report.share_hash),
            "difficulty_ratio": report.difficulty_ratio,
            "block_found": report.block_found,
            "timestamp": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        });
        writeln!(file, "{}", json)?;
        self.fallback_count += 1;

        Ok(())
    }
}

/// Attempt to establish a Noise connection to the ehash-mint.
///
/// After the Noise handshake, the mint immediately sends a `MintConnectionSetup`
/// message containing the scriptPubKey for solo-mining coinbase outputs.
/// This function reads that message and returns the script along with the write half.
async fn connect_to_mint(
    addr: std::net::SocketAddr,
    authority_pubkey: &Secp256k1PublicKey,
) -> Result<(NoiseTcpWriteHalf<EhashMessage<'static>>, ScriptBuf), String> {
    // Connect TCP with timeout
    let stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| "Connection timeout".to_string())?
        .map_err(|e| format!("TCP connect failed: {}", e))?;

    // Create Noise initiator with mint's public key
    let initiator = Initiator::from_raw_k(authority_pubkey.into_bytes())
        .map_err(|e| format!("Failed to create initiator: {:?}", e))?;

    // Perform Noise handshake
    // We need to import the NoiseTcpStream type for EhashMessage
    use stratum_apps::network_helpers::noise_stream::NoiseTcpStream;

    // Use a 30 second timeout for noise handshake
    let handshake_timeout = std::time::Duration::from_secs(30);
    let noise_stream = NoiseTcpStream::<EhashMessage<'static>>::new(
        stream,
        HandshakeRole::Initiator(initiator),
        handshake_timeout,
    )
    .await
    .map_err(|e| format!("Noise handshake failed: {:?}", e))?;

    // Split: keep read half alive to receive MintConnectionSetup
    let (mut read_half, write_half) = noise_stream.into_split();

    // Read the MintConnectionSetup message the mint sends right after handshake
    let coinbase_script = tokio::time::timeout(
        Duration::from_secs(10),
        read_mint_connection_setup(&mut read_half),
    )
    .await
    .map_err(|_| "Timeout waiting for MintConnectionSetup".to_string())?
    .map_err(|e| format!("Failed to read MintConnectionSetup: {}", e))?;

    // Drop read half — all subsequent communication is write-only
    drop(read_half);

    Ok((write_half, coinbase_script))
}

/// Read and parse the `MintConnectionSetup` message from the mint.
async fn read_mint_connection_setup(
    read_half: &mut NoiseTcpReadHalf<EhashMessage<'static>>,
) -> Result<ScriptBuf, String> {
    use stratum_apps::stratum_core::codec_sv2::StandardEitherFrame;
    use ehash_sv2::EhashParserError;

    let frame: StandardEitherFrame<EhashMessage<'static>> = read_half
        .read_frame()
        .await
        .map_err(|e| format!("read_frame error: {:?}", e))?;

    // Convert to Sv2Frame to access header and payload
    use stratum_apps::stratum_core::framing_sv2::framing::Sv2Frame;
    let mut sv2_frame: Sv2Frame<EhashMessage<'static>, _> = frame
        .try_into()
        .map_err(|_| "Failed to convert to Sv2Frame".to_string())?;

    let header = sv2_frame
        .get_header()
        .ok_or("Missing frame header")?;
    let msg_type = header.msg_type();

    let mut payload_bytes = sv2_frame.payload().to_vec();
    let message: EhashMessage<'_> = (msg_type, payload_bytes.as_mut_slice())
        .try_into()
        .map_err(|e: EhashParserError| format!("Parse error: {:?}", e))?;

    match message {
        EhashMessage::MintConnectionSetup(setup) => {
            let script_bytes = setup.coinbase_script_bytes().to_vec();
            let script = ScriptBuf::from_bytes(script_bytes);
            Ok(script)
        }
        other => Err(format!(
            "Expected MintConnectionSetup (0x04) but got message type 0x{:02x}",
            other.message_type()
        )),
    }
}

/// Convert ShareReportData to an EhashMessage and send it.
async fn send_share_report(
    writer: &mut NoiseTcpWriteHalf<EhashMessage<'static>>,
    report: &ShareReportData,
) -> Result<(), String> {
    // Create the wire-format message
    let pubkey: CompressedPubKey = report
        .pubkey
        .to_vec()
        .try_into()
        .map_err(|_| "Invalid pubkey length")?;
    let share_hash: U256 = report.share_hash.into();

    let message: EhashMessage<'static> = if report.block_found {
        BlockFoundReport::new(pubkey, share_hash, report.difficulty_ratio).into()
    } else {
        ShareReport::new(pubkey, share_hash, report.difficulty_ratio).into()
    };

    send_ehash_message(writer, message).await
}

/// Convert ChainTipUpdateData to an EhashMessage and send it.
async fn send_chain_tip_update(
    writer: &mut NoiseTcpWriteHalf<EhashMessage<'static>>,
    update: &ChainTipUpdateData,
) -> Result<(), String> {
    let prev_hash: U256 = update.prev_hash.into();
    let message: EhashMessage<'static> =
        ChainTipUpdate::new(prev_hash, update.height, update.n_bits).into();
    send_ehash_message(writer, message).await
}

/// Send an EhashMessage over the Noise connection.
async fn send_ehash_message(
    writer: &mut NoiseTcpWriteHalf<EhashMessage<'static>>,
    message: EhashMessage<'static>,
) -> Result<(), String> {
    // Get message metadata using IsSv2Message trait
    let message_type = message.message_type();
    let extension_type = message.extension_type();
    let channel_bit = message.channel_bit();

    // Create frame with Slice buffer type to match StandardEitherFrame
    let frame: Sv2Frame<EhashMessage<'static>, Slice> =
        Sv2Frame::from_message(message, message_type, extension_type, channel_bit)
            .ok_or("Failed to create frame: payload too large")?;

    // Send - Frame<T, B> implements From<Sv2Frame<T, B>>
    writer
        .write_frame(frame.into())
        .await
        .map_err(|e| format!("Write failed: {:?}", e))?;

    Ok(())
}

/// Run the mint communication task.
async fn run_mint_task(
    config: EhashMintConfig,
    mut message_receiver: MpscReceiver<MintMessage>,
    mut shutdown: broadcast::Receiver<()>,
    script_tx: Option<oneshot::Sender<ScriptBuf>>,
) {
    let addr = match config.socket_addr() {
        Some(addr) => addr,
        None => {
            error!("ehash-mint not properly configured, task exiting");
            return;
        }
    };

    let authority_pubkey = match &config.authority_pubkey {
        Some(pk) => pk.clone(),
        None => {
            error!("ehash-mint authority pubkey not configured, task exiting");
            return;
        }
    };

    info!(
        address = ?addr,
        "ehash-mint task started"
    );

    let mut connection_state = ConnectionState::Disconnected;
    let mut buffer: VecDeque<ShareReportData> = VecDeque::with_capacity(MAX_BUFFER_SIZE);
    let mut fallback_state = FallbackState::new(config.fallback_log_path.clone());

    let mut report_count: u64 = 0;
    let mut block_count: u64 = 0;
    let mut chain_tip_count: u64 = 0;
    let mut sent_count: u64 = 0;
    let mut retry_delay = Duration::from_millis(INITIAL_RETRY_DELAY_MS);
    let mut last_connect_attempt: Option<Instant> = None;
    // Oneshot sender for communicating the coinbase script to start() on first connect.
    let mut script_tx = script_tx;

    'main: loop {
        // Check if we should attempt to connect
        let should_connect = matches!(connection_state, ConnectionState::Disconnected)
            && last_connect_attempt
                .map(|t| t.elapsed() >= retry_delay)
                .unwrap_or(true);

        if should_connect {
            last_connect_attempt = Some(Instant::now());
            info!(address = ?addr, "Attempting to connect to ehash-mint");

            match connect_to_mint(addr, &authority_pubkey).await {
                Ok((writer, coinbase_script)) => {
                    info!(address = ?addr, "Connected to ehash-mint");
                    ehash_log!("ehash.connection.established",
                        "address": addr.to_string(),
                        "buffered_count": buffer.len()
                    );

                    // On first connect, send the coinbase script to start() so it can
                    // build miner_coinbase_outputs from the mint-provided address.
                    if let Some(tx) = script_tx.take() {
                        let script_len = coinbase_script.len();
                        if tx.send(coinbase_script).is_ok() {
                            ehash_log!("ehash.setup.received",
                                "address": addr.to_string(),
                                "script_len": script_len
                            );
                            info!(script_len, "MintConnectionSetup script forwarded to JDC startup");
                        }
                    }

                    connection_state = ConnectionState::Connected(writer);
                    retry_delay = Duration::from_millis(INITIAL_RETRY_DELAY_MS);

                    // Drain buffer
                    let buffered_count = buffer.len();
                    if buffered_count > 0 {
                        info!(count = buffered_count, "Draining buffered reports");
                    }
                }
                Err(e) => {
                    warn!(
                        address = ?addr,
                        error = %e,
                        retry_in_ms = retry_delay.as_millis(),
                        "Failed to connect to ehash-mint"
                    );
                    ehash_log!("ehash.connection.failed",
                        "address": addr.to_string(),
                        "error": e,
                        "retry_in_ms": retry_delay.as_millis() as u64
                    );
                    // Exponential backoff with cap
                    retry_delay =
                        std::cmp::min(retry_delay * 2, Duration::from_millis(MAX_RETRY_DELAY_MS));
                }
            }
        }

        // If connected, try to drain buffer first
        if let ConnectionState::Connected(ref mut writer) = connection_state {
            while let Some(report) = buffer.front() {
                match tokio::time::timeout(WRITE_TIMEOUT, send_share_report(writer, report)).await {
                    Ok(Ok(())) => {
                        buffer.pop_front();
                        sent_count += 1;
                    }
                    Ok(Err(e)) => {
                        warn!(error = %e, "Connection lost while draining buffer");
                        connection_state = ConnectionState::Disconnected;
                        break;
                    }
                    Err(_) => {
                        warn!("Write timeout while draining buffer, treating as connection lost");
                        connection_state = ConnectionState::Disconnected;
                        break;
                    }
                }
            }
        }

        // Update fallback state
        let is_connected = matches!(connection_state, ConnectionState::Connected(_));
        let buffer_full = buffer.len() >= MAX_BUFFER_SIZE;
        fallback_state.update_buffer_full(buffer_full);

        // Poll for messages using try_recv instead of recv().await to sidestep
        // a waker-delivery bug after pool→solo fallback (same class as the cm→ds
        // fix in downstream/mod.rs). The parked recv() future's waker is not
        // delivered by subsequent try_send() calls from a new ChannelManager's
        // sender clone; polling every 50ms bypasses the waker entirely.
        tokio::select! {
            biased;

            _ = shutdown.recv() => {
                info!(
                    report_count,
                    block_count,
                    chain_tip_count,
                    sent_count,
                    buffered = buffer.len(),
                    fallback_count = fallback_state.fallback_count,
                    "ehash-mint task shutting down"
                );
                break 'main;
            }

            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                loop {
                    match message_receiver.try_recv() {
                        Ok(MintMessage::ShareReport(report)) => {
                            report_count += 1;
                            let share_hash_hex = hex::encode(&report.share_hash[..8]);
                            let pubkey_hex = hex::encode(&report.pubkey[..8]);

                            if report.block_found {
                                block_count += 1;
                                info!(
                                    share_hash = %share_hash_hex,
                                    pubkey = %pubkey_hex,
                                    difficulty_ratio = report.difficulty_ratio,
                                    "BlockFoundReport received"
                                );
                                ehash_log!("ehash.report.queued",
                                    "share_hash": share_hash_hex,
                                    "pubkey": pubkey_hex,
                                    "difficulty_ratio": report.difficulty_ratio,
                                    "block_found": true
                                );
                            } else {
                                debug!(
                                    share_hash = %share_hash_hex,
                                    pubkey = %pubkey_hex,
                                    difficulty_ratio = report.difficulty_ratio,
                                    "ShareReport received"
                                );
                                ehash_log!("ehash.report.queued",
                                    "share_hash": share_hash_hex,
                                    "pubkey": pubkey_hex,
                                    "difficulty_ratio": report.difficulty_ratio,
                                    "block_found": false
                                );
                            }

                            // Try to send immediately if connected
                            if let ConnectionState::Connected(ref mut writer) = connection_state {
                                match tokio::time::timeout(WRITE_TIMEOUT, send_share_report(writer, &report)).await {
                                    Ok(Ok(())) => {
                                        sent_count += 1;
                                        ehash_log!("ehash.report.sent",
                                            "share_hash": share_hash_hex,
                                            "block_found": report.block_found
                                        );
                                        continue;
                                    }
                                    Ok(Err(e)) => {
                                        warn!(error = %e, "Connection lost while sending report");
                                        connection_state = ConnectionState::Disconnected;
                                    }
                                    Err(_) => {
                                        warn!("Write timeout sending report, connection lost");
                                        connection_state = ConnectionState::Disconnected;
                                    }
                                }
                            }

                            // Buffer the report
                            if buffer.len() < MAX_BUFFER_SIZE {
                                buffer.push_back(report.clone());
                                ehash_log!("ehash.report.buffered",
                                    "share_hash": share_hash_hex,
                                    "block_found": report.block_found,
                                    "buffer_size": buffer.len()
                                );
                            } else if fallback_state.should_use_fallback(true, is_connected) {
                                if let Err(e) = fallback_state.write_to_fallback(&report) {
                                    error!(error = %e, "Failed to write to fallback file");
                                } else {
                                    ehash_log!("ehash.fallback.written",
                                        "share_hash": share_hash_hex,
                                        "block_found": report.block_found,
                                        "fallback_count": fallback_state.fallback_count
                                    );
                                }
                            } else {
                                buffer.pop_front();
                                buffer.push_back(report);
                                debug!("Buffer full, dropped oldest report");
                            }
                        }
                        Ok(MintMessage::ChainTipUpdate(update)) => {
                            chain_tip_count += 1;
                            let prev_hash_hex = hex::encode(&update.prev_hash[..8]);

                            debug!(
                                height = update.height,
                                prev_hash = %prev_hash_hex,
                                "ChainTipUpdate received"
                            );
                            ehash_log!("ehash.chain_tip.queued",
                                "height": update.height,
                                "prev_hash": prev_hash_hex
                            );

                            if let ConnectionState::Connected(ref mut writer) = connection_state {
                                match tokio::time::timeout(WRITE_TIMEOUT, send_chain_tip_update(writer, &update)).await {
                                    Ok(Ok(())) => {
                                        ehash_log!("ehash.chain_tip.sent",
                                            "height": update.height,
                                            "prev_hash": prev_hash_hex
                                        );
                                    }
                                    Ok(Err(e)) => {
                                        warn!(
                                            error = %e,
                                            height = update.height,
                                            "Failed to send chain tip update (connection lost)"
                                        );
                                        connection_state = ConnectionState::Disconnected;
                                    }
                                    Err(_) => {
                                        warn!(
                                            height = update.height,
                                            "Write timeout sending chain tip update, connection lost"
                                        );
                                        connection_state = ConnectionState::Disconnected;
                                    }
                                }
                            } else {
                                debug!(
                                    height = update.height,
                                    "Dropping chain tip update (not connected)"
                                );
                            }
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            info!("ehash-mint message channel closed");
                            break 'main;
                        }
                    }
                }
            }
        }
    }

    info!(
        report_count,
        block_count,
        chain_tip_count,
        sent_count,
        fallback_count = fallback_state.fallback_count,
        "ehash-mint task stopped"
    );
}

/// Create a share report from share validation data.
///
/// This helper is called from the share validation code to create a report
/// that can be sent through the async channel.
///
/// # Arguments
/// * `pubkey` - Miner's ehash pubkey (from the channel's stored hpub)
/// * `share_hash` - SHA256d hash of the share (from validation result)
/// * `difficulty_ratio` - Actual hash difficulty ratio: network_target / share_hash
/// * `block_found` - Whether this share found a valid block
pub fn create_share_report(
    pubkey: &EhashPubkey,
    share_hash: [u8; 32],
    difficulty_ratio: f64,
    block_found: bool,
) -> ShareReportData {
    let mut pubkey_bytes = [0u8; 33];
    pubkey_bytes.copy_from_slice(pubkey.as_bytes());

    ShareReportData {
        pubkey: pubkey_bytes,
        share_hash,
        difficulty_ratio,
        block_found,
    }
}

/// Compute the actual difficulty ratio of a share from its hash.
///
/// Returns `share_difficulty / network_difficulty` = `network_target / share_hash`,
/// where both are interpreted as 256-bit unsigned integers (LE byte order).
///
/// This measures how lucky the actual hash was relative to the network target,
/// NOT the assigned channel difficulty. A share hash with more leading zeros
/// (in big-endian) represents higher difficulty and yields a higher ratio.
///
/// Returns None if the share hash is all zeros (impossible in practice).
pub fn difficulty_ratio_from_hash(share_hash_le: &[u8; 32], network_target_le: &[u8]) -> Option<f64> {
    // Convert both to big-endian for MSB comparison
    let mut hash_be = *share_hash_le;
    hash_be.reverse();
    let mut target_be = [0u8; 32];
    let len = network_target_le.len().min(32);
    target_be[32 - len..].copy_from_slice(&network_target_le[..len]);
    target_be.reverse();

    // Find the most significant non-zero byte of the share hash
    let hash_msb = hash_be.iter().position(|&b| b != 0)?;
    let target_msb = target_be.iter().position(|&b| b != 0).unwrap_or(31);

    // Extract up to 8 bytes from the MSB position as f64 (~53 bits of precision).
    let extract_f64 = |bytes: &[u8; 32], msb_pos: usize| -> f64 {
        let mut val: u64 = 0;
        for i in 0..8 {
            let pos = msb_pos + i;
            if pos < 32 {
                val = (val << 8) | (bytes[pos] as u64);
            } else {
                val <<= 8;
            }
        }
        val as f64
    };

    let hash_val = extract_f64(&hash_be, hash_msb);
    let target_val = extract_f64(&target_be, target_msb);

    if hash_val == 0.0 {
        return None;
    }

    // ratio = target / hash, adjusted for byte-position difference.
    // A lower MSB position means the value is larger.
    let byte_shift = (hash_msb as i32) - (target_msb as i32);
    let ratio = (target_val / hash_val) * 256.0_f64.powi(byte_shift);

    Some(ratio)
}

/// Decode the absolute block height committed in a coinbase scriptSig prefix (BIP34).
///
/// `NewTemplate::coinbase_prefix` is the leading bytes of the coinbase input's
/// scriptSig, which BIP34 requires to begin with a push of the block height as a
/// minimally-encoded `CScriptNum` (little-endian, sign-magnitude).
///
/// Returns `None` when the prefix is empty, uses an opcode that is not a height
/// push, or is truncated. Callers should fall back to
/// [`ehash_sv2::HEIGHT_UNKNOWN`] in that case rather than guessing.
pub fn bip34_height_from_coinbase_prefix(prefix: &[u8]) -> Option<u64> {
    let (&opcode, rest) = prefix.split_first()?;

    match opcode {
        // OP_0 — height 0 (genesis; never seen in a template, but well-defined).
        0x00 => Some(0),
        // OP_PUSHBYTES_1..=OP_PUSHBYTES_4: `opcode` little-endian bytes follow.
        // Wider pushes are not a valid minimal encoding of any real height.
        len @ 0x01..=0x04 => {
            let len = len as usize;
            let bytes = rest.get(..len)?;
            // Sign-magnitude: the top bit of the most significant byte is the sign.
            // A negative height is nonsense, so reject rather than mis-decode.
            if bytes[len - 1] & 0x80 != 0 {
                return None;
            }
            let mut height: u64 = 0;
            for (i, &b) in bytes.iter().enumerate() {
                height |= (b as u64) << (8 * i);
            }
            Some(height)
        }
        // OP_1..=OP_16 encode heights 1..=16 (regtest only).
        0x51..=0x60 => Some((opcode - 0x50) as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bip34_height_decode() {
        // Three-byte push, the common mainnet case: height 901_234 = 0x0DC072.
        assert_eq!(
            bip34_height_from_coinbase_prefix(&[0x03, 0x72, 0xc0, 0x0d]),
            Some(901_234)
        );
        // Trailing bytes after the height push (extranonce, tag) are ignored.
        assert_eq!(
            bip34_height_from_coinbase_prefix(&[0x03, 0x72, 0xc0, 0x0d, 0xde, 0xad, 0xbe, 0xef]),
            Some(901_234)
        );
        // Single-byte push.
        assert_eq!(bip34_height_from_coinbase_prefix(&[0x01, 0x7f]), Some(127));
        // Two-byte push, needed once the high bit of the low byte is set.
        assert_eq!(
            bip34_height_from_coinbase_prefix(&[0x02, 0x80, 0x00]),
            Some(128)
        );
        // Four-byte push.
        assert_eq!(
            bip34_height_from_coinbase_prefix(&[0x04, 0x01, 0x02, 0x03, 0x04]),
            Some(0x0403_0201)
        );
        // Small-integer opcodes (regtest).
        assert_eq!(bip34_height_from_coinbase_prefix(&[0x51]), Some(1));
        assert_eq!(bip34_height_from_coinbase_prefix(&[0x60]), Some(16));
        assert_eq!(bip34_height_from_coinbase_prefix(&[0x00]), Some(0));
    }

    #[test]
    fn test_bip34_height_decode_rejects_malformed() {
        // Empty prefix.
        assert_eq!(bip34_height_from_coinbase_prefix(&[]), None);
        // Truncated push: claims 3 bytes, supplies 2.
        assert_eq!(bip34_height_from_coinbase_prefix(&[0x03, 0x72, 0xc0]), None);
        // Negative CScriptNum — sign bit set on the most significant byte.
        assert_eq!(bip34_height_from_coinbase_prefix(&[0x01, 0x81]), None);
        // Push too wide to be a height.
        assert_eq!(
            bip34_height_from_coinbase_prefix(&[0x05, 0x01, 0x02, 0x03, 0x04, 0x05]),
            None
        );
        // Not a push opcode at all.
        assert_eq!(bip34_height_from_coinbase_prefix(&[0xac, 0x01]), None);
    }

    #[test]
    fn test_pubkey_store() {
        let mut store = EhashPubkeyStore::new();
        assert!(store.is_empty());

        // Create a dummy pubkey
        let pubkey_bytes = [0x02u8; 33];
        let pubkey = EhashPubkey::from_bytes(&pubkey_bytes).unwrap();

        // Insert and retrieve
        store.insert(1, 10, pubkey.clone());
        assert_eq!(store.len(), 1);
        assert!(store.get(1, 10).is_some());
        assert!(store.get(1, 11).is_none());
        assert!(store.get(2, 10).is_none());

        // Remove single
        store.remove(1, 10);
        assert!(store.is_empty());

        // Remove by downstream
        store.insert(1, 10, pubkey.clone());
        store.insert(1, 11, pubkey.clone());
        store.insert(2, 10, pubkey.clone());
        assert_eq!(store.len(), 3);

        store.remove_downstream(1);
        assert_eq!(store.len(), 1);
        assert!(store.get(2, 10).is_some());
    }

    #[test]
    fn test_create_share_report() {
        let pubkey_bytes = [0x02u8; 33];
        let pubkey = EhashPubkey::from_bytes(&pubkey_bytes).unwrap();
        let share_hash = [0xab; 32];

        let report = create_share_report(&pubkey, share_hash, 0.001, false);

        assert_eq!(report.pubkey, pubkey_bytes);
        assert_eq!(report.share_hash, share_hash);
        assert!((report.difficulty_ratio - 0.001).abs() < 1e-10);
        assert!(!report.block_found);
    }

    #[test]
    fn test_create_block_found_report() {
        let pubkey_bytes = [0x03u8; 33];
        let pubkey = EhashPubkey::from_bytes(&pubkey_bytes).unwrap();
        let share_hash = [0xcd; 32];

        let report = create_share_report(&pubkey, share_hash, 1.5, true);

        assert!(report.block_found);
        assert!((report.difficulty_ratio - 1.5).abs() < 1e-10);
    }

    // --- difficulty_ratio_from_hash tests ---

    #[test]
    fn test_difficulty_ratio_hash_equals_target() {
        // When share hash == network target, ratio should be ~1.0
        let mut target_le = [0u8; 32];
        target_le[22] = 0x03;
        target_le[21] = 0x45;

        let hash_le = target_le;
        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        assert!(
            (ratio - 1.0).abs() < 0.01,
            "Expected ~1.0 when hash == target, got {}",
            ratio
        );
    }

    #[test]
    fn test_difficulty_ratio_2x_lucky() {
        // Share hash at half the target value = 2x difficulty ratio
        let mut target_le = [0u8; 32];
        target_le[20] = 0x80;

        let mut hash_le = [0u8; 32];
        hash_le[20] = 0x40; // half the value

        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        assert!(
            (ratio - 2.0).abs() < 0.01,
            "Expected ~2.0 for 2x lucky share, got {}",
            ratio
        );
    }

    #[test]
    fn test_difficulty_ratio_10x_lucky() {
        // Share hash at 1/10th the target value = 10x difficulty ratio
        let mut target_le = [0u8; 32];
        target_le[20] = 0x64; // 100 decimal

        let mut hash_le = [0u8; 32];
        hash_le[20] = 0x0A; // 10 decimal = 1/10th

        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        assert!(
            (ratio - 10.0).abs() < 0.1,
            "Expected ~10.0 for 10x lucky share, got {}",
            ratio
        );
    }

    #[test]
    fn test_difficulty_ratio_cross_byte_boundary() {
        // Target at one byte position, hash crosses into a higher byte
        // Target: 0x0100 at bytes 20-21 (LE) = BE bytes 11-10
        let mut target_le = [0u8; 32];
        target_le[21] = 0x01;
        target_le[20] = 0x00;

        // Hash: 0x0010 at bytes 20-21 (LE) = 16x smaller
        let mut hash_le = [0u8; 32];
        hash_le[21] = 0x00;
        hash_le[20] = 0x10;

        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        assert!(
            (ratio - 16.0).abs() < 0.5,
            "Expected ~16.0 for cross-byte 16x lucky share, got {}",
            ratio
        );
    }

    #[test]
    fn test_difficulty_ratio_all_zero_hash_returns_none() {
        let target_le = [0x01u8; 32];
        let hash_le = [0u8; 32];
        assert!(difficulty_ratio_from_hash(&hash_le, &target_le).is_none());
    }

    #[test]
    fn test_difficulty_ratio_normal_bitaxe_share() {
        // Simulates a typical Bitaxe share that barely meets its assigned difficulty.
        // Network target at ~125T difficulty: significant bytes near end of LE array
        let mut target_le = [0u8; 32];
        // BE: 9 leading zero bytes, then 0x03 0x45...
        // LE byte 22 = 0x03, byte 21 = 0x45
        target_le[22] = 0x03;
        target_le[21] = 0x45;

        // Bitaxe share at channel difficulty ~1400:
        // Channel target ≈ 2^256 / 1400 ≈ very large value
        // The hash just barely meets it, so it's much larger than network target.
        // Hash will have significant bytes much further "right" in BE (further left in LE)
        // For ~1400 diff: hash BE has ~5 leading zeros, significant at byte ~5
        // That's LE byte 26
        let mut hash_le = [0u8; 32];
        hash_le[26] = 0x48;
        hash_le[25] = 0xA0;

        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        // hash is at BE byte 5, target at BE byte 9
        // byte_shift = 5 - 9 = -4
        // ratio = (target_val / hash_val) * 256^(-4)
        // Should be very small (share is much easier than network)
        assert!(
            ratio < 1e-5,
            "Normal Bitaxe share should have tiny ratio vs network, got {:.2e}",
            ratio
        );
        assert!(ratio > 0.0, "Ratio should be positive");
    }

    #[test]
    fn test_difficulty_ratio_mainnet_block_found() {
        // If a share actually finds a block, its hash must be below network target.
        // hash < target means ratio > 1.0
        let mut target_le = [0u8; 32];
        target_le[22] = 0x03;
        target_le[21] = 0x45;

        // Hash is below target (more leading zeros in BE)
        // Same byte positions but smaller value
        let mut hash_le = [0u8; 32];
        hash_le[22] = 0x02; // less than target's 0x03
        hash_le[21] = 0x00;

        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        assert!(
            ratio > 1.0,
            "Block-finding share must have ratio > 1.0, got {}",
            ratio
        );
        // 0x0345 / 0x0200 ≈ 1.63
        assert!(
            (ratio - 1.63).abs() < 0.1,
            "Expected ~1.63, got {}",
            ratio
        );
    }

    #[test]
    fn test_difficulty_ratio_precision_large_shift() {
        // Test with large byte-position differences (realistic for low-hashrate miners)
        // Network target at BE byte 9 (LE byte 22)
        let mut target_le = [0u8; 32];
        target_le[22] = 0x03;
        target_le[21] = 0x45;

        // Hash at BE byte 3 (LE byte 28) — representing extremely easy share
        let mut hash_le = [0u8; 32];
        hash_le[28] = 0x7F;

        let ratio = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        // byte_shift = 3 - 9 = -6, so ratio = (target_val/hash_val) * 256^(-6)
        // ≈ (0x0345.../0x7F00...) * 1/256^6 ≈ (0.026) * (3.55e-15) — extremely tiny
        assert!(
            ratio < 1e-10,
            "Expected very small ratio for 6-byte shift, got {:.2e}",
            ratio
        );
        assert!(ratio > 0.0);
    }

    #[test]
    fn test_difficulty_ratio_symmetry() {
        // ratio(hash, target) * ratio(target, hash) ≈ 1.0
        let mut target_le = [0u8; 32];
        target_le[20] = 0xAB;
        target_le[19] = 0xCD;

        let mut hash_le = [0u8; 32];
        hash_le[20] = 0x12;
        hash_le[19] = 0x34;

        let r1 = difficulty_ratio_from_hash(&hash_le, &target_le).unwrap();
        let r2 = difficulty_ratio_from_hash(&target_le, &hash_le).unwrap();

        let product = r1 * r2;
        assert!(
            (product - 1.0).abs() < 0.01,
            "ratio(h,t) * ratio(t,h) should ≈ 1.0, got {}",
            product
        );
    }
}
