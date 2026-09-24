//! ## Translator Configuration Module
//!
//! Defines [`TranslatorConfig`], the primary configuration structure for the Translator.
//!
//! This module provides the necessary structures to configure the Translator,
//! managing connections and settings for both upstream and downstream interfaces.
//!
//! This module handles:
//! - Upstream server address, port, and authentication key ([`Upstream`])
//! - Downstream interface address and port ([`TranslatorConfig::downstream_address`],
//!   [`TranslatorConfig::downstream_port`])
//! - Supported protocol versions
//! - Downstream difficulty adjustment parameters ([`DownstreamDifficultyConfig`])
use std::path::{Path, PathBuf};

use serde::Deserialize;
use std::net::SocketAddr;
#[cfg(feature = "iroh-transport")]
use stratum_apps::network_helpers::transport::PreferTransport;
use stratum_apps::{
    config_helpers::opt_path_from_toml,
    key_utils::Secp256k1PublicKey,
    payout::{MissingMinerPayoutMode, PayoutMode, PayoutModeError},
    utils::types::{Hashrate, SharesPerMinute},
};

/// Configuration for the Translator.
#[derive(Debug, Deserialize, Clone)]
pub struct TranslatorConfig {
    pub upstreams: Vec<Upstream>,
    /// The address for the downstream interface.
    pub downstream_address: String,
    /// The port for the downstream interface.
    pub downstream_port: u16,
    /// The maximum supported protocol version for communication.
    pub max_supported_version: u16,
    /// The minimum supported protocol version for communication.
    pub min_supported_version: u16,
    /// The size of the extranonce2 field for downstream mining connections.
    pub downstream_extranonce2_size: u16,
    /// Whether to verify upstream coinbase outputs against a payout address encoded in each
    /// upstream `user_identity`. Defaults to `false` for standard pool-mining configurations,
    /// which trust the upstream's payout policy.
    #[serde(default)]
    pub verify_payout: bool,
    /// Configuration settings for managing difficulty on the downstream connection.
    pub downstream_difficulty_config: DownstreamDifficultyConfig,
    /// Whether to aggregate all downstream connections into a single upstream channel.
    /// If true, all miners share one channel. If false, each miner gets its own channel.
    pub aggregate_channels: bool,
    /// Protocol extensions that the translator supports (will request if supported by server).
    #[serde(default)]
    pub supported_extensions: Vec<u16>,
    /// Past jobs retained per channel for late-share validation.
    ///
    /// `None` and `Some(0)` both select the `channels_sv2` default. It is a retention window —
    /// `cap / job rate` — and here the upstream sets the rate; see `channels_sv2` for sizing.
    #[serde(default)]
    pub max_past_jobs: Option<usize>,
    /// Protocol extensions that the translator requires (server must support these).
    /// If the upstream server doesn't support these, the translator will fail over to another
    /// upstream.
    #[serde(default)]
    pub required_extensions: Vec<u16>,
    /// Optional ehash public key (bech32 "hpub1..." format) for the translator.
    /// In aggregated mode, this is sent as the RegisterChannelPubkey for the single upstream
    /// channel. In non-aggregated mode, this is the fallback hpub used when a miner's
    /// user_identity does not contain a valid hpub.
    #[serde(default)]
    pub ehash_hpub: Option<String>,
    /// The path to the log file for the Translator.
    #[serde(default, deserialize_with = "opt_path_from_toml")]
    log_file: Option<PathBuf>,
    /// Optional monitoring server bind address
    #[serde(default)]
    monitoring_address: Option<SocketAddr>,
    #[serde(default)]
    monitoring_cache_refresh_secs: Option<u64>,
    #[serde(default)]
    miner_telemetry: MinerTelemetryConfig,
    /// Optional iroh transport configuration. When present, the translator
    /// builds an iroh [`Endpoint`](iroh::Endpoint) at startup and uses it to
    /// dial upstreams whose `[[upstreams]]` entry has `prefer_transport = "iroh"`.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub iroh: Option<stratum_apps::network_helpers::iroh::IrohRoleConfig>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MinerTelemetryConfig {
    /// Private IPv4 CIDRs to scan for miner management interfaces.
    #[serde(default)]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Upstream {
    /// The address of the upstream server.
    pub address: String,
    /// The port of the upstream server.
    pub port: u16,
    /// The Secp256k1 public key used to authenticate the upstream authority.
    pub authority_pubkey: Secp256k1PublicKey,
    /// The user identity/username to use when connecting to the pool.
    /// This will be appended with a counter for each mining channel (e.g., username.miner1,
    /// username.miner2).
    pub user_identity: String,
    /// Optional iroh NodeId of the upstream. Required when
    /// `prefer_transport = "iroh"`; ignored otherwise.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub iroh_node_id: Option<String>,
    /// Optional iroh relay URL hint for this peer. Empty string is treated
    /// the same as `None`.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub iroh_relay_url: Option<String>,
    /// Per-peer transport selection. An upstream is one transport — set
    /// `iroh` to dial via iroh (requires `iroh_node_id`), otherwise leave
    /// unset for TCP. Operators who want both for the same physical peer
    /// configure two `[[upstreams]]` entries.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub prefer_transport: PreferTransport,
}

impl Upstream {
    /// Creates a new `UpstreamConfig` instance.
    pub fn new(
        address: String,
        port: u16,
        authority_pubkey: Secp256k1PublicKey,
        user_identity: String,
    ) -> Self {
        Self {
            address,
            port,
            authority_pubkey,
            user_identity,
            #[cfg(feature = "iroh-transport")]
            iroh_node_id: None,
            #[cfg(feature = "iroh-transport")]
            iroh_relay_url: None,
            #[cfg(feature = "iroh-transport")]
            prefer_transport: PreferTransport::default(),
        }
    }
}

impl TranslatorConfig {
    /// Creates a new `TranslatorConfig` instance with the specified upstream and downstream
    /// configurations and version constraints.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        upstreams: Vec<Upstream>,
        downstream_address: String,
        downstream_port: u16,
        downstream_difficulty_config: DownstreamDifficultyConfig,
        max_supported_version: u16,
        min_supported_version: u16,
        downstream_extranonce2_size: u16,
        verify_payout: bool,
        aggregate_channels: bool,
        supported_extensions: Vec<u16>,
        required_extensions: Vec<u16>,
        monitoring_address: Option<SocketAddr>,
        monitoring_cache_refresh_secs: Option<u64>,
    ) -> Self {
        Self {
            upstreams,
            // Programmatic construction takes the library default; the file-based path
            // sets it via serde, and callers can assign the field directly.
            max_past_jobs: None,
            downstream_address,
            downstream_port,
            max_supported_version,
            min_supported_version,
            downstream_extranonce2_size,
            verify_payout,
            downstream_difficulty_config,
            aggregate_channels,
            supported_extensions,
            required_extensions,
            ehash_hpub: None,
            log_file: None,
            monitoring_address,
            monitoring_cache_refresh_secs,
            miner_telemetry: MinerTelemetryConfig::default(),
            #[cfg(feature = "iroh-transport")]
            iroh: None,
        }
    }

    /// Returns the optional iroh transport configuration. `None` when the
    /// `[iroh]` block is absent from the TOML config -- TCP-only behavior.
    #[cfg(feature = "iroh-transport")]
    pub fn iroh(&self) -> Option<&stratum_apps::network_helpers::iroh::IrohRoleConfig> {
        self.iroh.as_ref()
    }

    /// Returns the monitoring server bind address (if enabled)
    pub fn monitoring_address(&self) -> Option<SocketAddr> {
        self.monitoring_address
    }

    /// Returns the monitoring cache refresh interval in seconds.
    pub fn monitoring_cache_refresh_secs(&self) -> Option<u64> {
        self.monitoring_cache_refresh_secs
    }

    /// Returns the miner management CIDRs used for telemetry discovery.
    pub fn miner_telemetry_cidrs(&self) -> &[String] {
        &self.miner_telemetry.cidrs
    }

    pub(crate) fn expected_payout_distribution(
        &self,
        user_identity: &str,
    ) -> Result<Option<PayoutMode>, PayoutModeError> {
        if !self.verify_payout {
            return Ok(None);
        }

        match PayoutMode::try_from(user_identity) {
            Ok(
                payout_mode @ (PayoutMode::Solo { .. }
                | PayoutMode::LegacySolo { .. }
                | PayoutMode::Donate { .. }),
            ) => Ok(Some(payout_mode)),
            Ok(PayoutMode::FullDonation) => Err(PayoutModeError::MissingMinerPayout {
                user_identity: user_identity.to_string(),
                mode: MissingMinerPayoutMode::FullDonation,
            }),
            Err(PayoutModeError::NoPayoutMode(_)) => Err(PayoutModeError::MissingMinerPayout {
                user_identity: user_identity.to_string(),
                mode: MissingMinerPayoutMode::NoPayoutMode,
            }),
            Err(e) => Err(e),
        }
    }

    /// Parses and validates the configured ehash_hpub, returning the parsed pubkey if valid.
    pub fn parsed_ehash_hpub(&self) -> Option<ehash_core::EhashPubkey> {
        self.ehash_hpub
            .as_ref()
            .and_then(|s| ehash_core::EhashPubkey::from_bech32(s).ok())
    }

    pub fn set_log_dir(&mut self, log_dir: Option<PathBuf>) {
        if let Some(dir) = log_dir {
            self.log_file = Some(dir);
        }
    }
    pub fn log_dir(&self) -> Option<&Path> {
        self.log_file.as_deref()
    }
}

/// Configuration settings for managing difficulty adjustments on the downstream connection.
#[derive(Debug, Deserialize, Clone)]
pub struct DownstreamDifficultyConfig {
    /// The minimum hashrate expected from an individual miner on the downstream connection.
    pub min_individual_miner_hashrate: Hashrate,
    /// The target number of shares per minute for difficulty adjustment.
    pub shares_per_minute: SharesPerMinute,
    /// Whether to enable variable difficulty adjustment mechanism.
    /// If false, difficulty will be managed by upstream (useful with JDC).
    pub enable_vardiff: bool,
    /// Minimum idle interval in seconds before sending a miner a keepalive job.
    /// The translator will send periodic mining.notify messages with updated time
    /// to prevent SV1 miners from timing out when the upstream doesn't send new jobs
    /// frequently enough (e.g., due to low Bitcoin mempool activity).
    /// Only miners whose individual interval has elapsed receive a keepalive. Aggregated
    /// keepalive generation advances nTime at most once per interval; other overdue miners
    /// reuse the latest shared keepalive. Normal upstream jobs are not delayed by this interval.
    /// Set to 0 to disable keepalive jobs.
    pub job_keepalive_interval_secs: u16,
    // Developer mode configuration (only available with `developer_mode` feature).
    // This is intentionally not documented in example configs to discourage production use.
    // Developers looking at this code will understand the implications.
    //
    // When `developer_mode` is enabled, share proof-of-work validation is skipped.
    // This allows simulated miners (that don't produce real PoW) to submit shares
    // for testing purposes. The translator will accept any share with a valid job_id.
    //
    // WARNING: Never enable this in production - it completely disables share validation.
    //
    // Build with: cargo build --features developer_mode
    // Config:
    //   [downstream_difficulty_config]
    //   developer_mode = true
    //   developer_mode_warning_interval_mins = 5
    #[cfg(feature = "developer_mode")]
    #[serde(default)]
    pub developer_mode: bool,
    #[cfg(feature = "developer_mode")]
    #[serde(default = "default_developer_mode_warning_interval_mins")]
    pub developer_mode_warning_interval_mins: u64,
}

#[cfg(feature = "developer_mode")]
fn default_developer_mode_warning_interval_mins() -> u64 {
    5
}

impl DownstreamDifficultyConfig {
    /// Creates a new `DownstreamDifficultyConfig` instance.
    pub fn new(
        min_individual_miner_hashrate: Hashrate,
        shares_per_minute: SharesPerMinute,
        enable_vardiff: bool,
        job_keepalive_interval_secs: u16,
    ) -> Self {
        Self {
            min_individual_miner_hashrate,
            shares_per_minute,
            enable_vardiff,
            job_keepalive_interval_secs,
            #[cfg(feature = "developer_mode")]
            developer_mode: false,
            #[cfg(feature = "developer_mode")]
            developer_mode_warning_interval_mins: default_developer_mode_warning_interval_mins(),
        }
    }

    /// Returns whether developer mode is enabled.
    /// Always returns false when compiled without the `developer_mode` feature.
    #[cfg(feature = "developer_mode")]
    pub fn is_developer_mode(&self) -> bool {
        self.developer_mode
    }

    #[cfg(not(feature = "developer_mode"))]
    pub fn is_developer_mode(&self) -> bool {
        false
    }

    /// Returns the developer mode warning interval in minutes.
    /// Returns 0 when compiled without the `developer_mode` feature.
    #[cfg(feature = "developer_mode")]
    pub fn developer_mode_warning_interval_mins(&self) -> u64 {
        self.developer_mode_warning_interval_mins
    }

    #[cfg(not(feature = "developer_mode"))]
    pub fn developer_mode_warning_interval_mins(&self) -> u64 {
        0
    }
}

/// Parse an `ehash-pair://` invitation URI into its components.
///
/// Returns `(node_id, pair_token, authority_pubkey)` on success.
///
/// The URI format matches the one produced by `jd-client`'s `iroh_admin` module:
///   `ehash-pair://<jdc_node_id>/<pair_token>/<authority_pubkey>`
#[cfg(feature = "iroh-transport")]
pub fn parse_pair_invitation(uri: &str) -> Result<(String, String, String), String> {
    let stripped = uri
        .strip_prefix("ehash-pair://")
        .ok_or_else(|| "URI must start with ehash-pair://".to_string())?;

    let parts: Vec<&str> = stripped.split('/').collect();
    if parts.len() != 3 {
        return Err(format!(
            "expected 3 path segments (node_id/token/pubkey), got {}",
            parts.len()
        ));
    }

    let node_id = parts[0].to_string();
    let pair_token = parts[1].to_string();
    let authority_pubkey = parts[2].to_string();

    if node_id.is_empty() {
        return Err("node_id cannot be empty".to_string());
    }
    if pair_token.len() != 64 {
        return Err(format!(
            "pair token must be 64 hex chars, got {}",
            pair_token.len()
        ));
    }
    if authority_pubkey.is_empty() {
        return Err("authority_pubkey cannot be empty".to_string());
    }

    Ok((node_id, pair_token, authority_pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn create_test_upstream() -> Upstream {
        // Use a valid base58-encoded public key from the key-utils test cases
        let pubkey_str = "9bDuixKmZqAJnrmP746n8zU1wyAQRrus7th9dxnkPg6RzQvCnan";
        let pubkey = Secp256k1PublicKey::from_str(pubkey_str).unwrap();
        Upstream::new("127.0.0.1".to_string(), 4444, pubkey, "IT_TEST".to_string())
    }

    fn create_test_difficulty_config() -> DownstreamDifficultyConfig {
        DownstreamDifficultyConfig::new(100.0, 5.0, true, 60)
    }

    #[test]
    fn test_upstream_creation() {
        let upstream = create_test_upstream();
        assert_eq!(upstream.address, "127.0.0.1");
        assert_eq!(upstream.port, 4444);
    }

    #[test]
    fn test_downstream_difficulty_config_creation() {
        let config = create_test_difficulty_config();
        assert_eq!(config.min_individual_miner_hashrate, 100.0);
        assert_eq!(config.shares_per_minute, 5.0);
        assert!(config.enable_vardiff);
    }

    #[test]
    fn test_translator_config_creation() {
        let upstreams = vec![create_test_upstream()];
        let difficulty_config = create_test_difficulty_config();

        let config = TranslatorConfig::new(
            upstreams,
            "0.0.0.0".to_string(),
            3333,
            difficulty_config,
            2,
            1,
            4,
            false,
            true,
            vec![],
            vec![],
            None,
            None,
        );

        assert_eq!(config.upstreams.len(), 1);
        assert_eq!(config.downstream_address, "0.0.0.0");
        assert_eq!(config.downstream_port, 3333);
        assert_eq!(config.max_supported_version, 2);
        assert_eq!(config.min_supported_version, 1);
        assert_eq!(config.downstream_extranonce2_size, 4);
        assert!(!config.verify_payout);
        assert!(config.aggregate_channels);
        assert!(config.supported_extensions.is_empty());
        assert!(config.required_extensions.is_empty());
        assert!(config.log_file.is_none());
    }

    #[test]
    fn payout_verification_requires_explicit_opt_in() {
        let upstreams = vec![create_test_upstream()];
        let difficulty_config = create_test_difficulty_config();
        let payout_address = "bc1qtzqxqaxyy6lda2fhdtp5dp0v56vlf6g0tljy2x";

        let disabled_config = TranslatorConfig::new(
            upstreams.clone(),
            "0.0.0.0".to_string(),
            3333,
            difficulty_config.clone(),
            2,
            1,
            4,
            false,
            true,
            vec![],
            vec![],
            None,
            None,
        );

        assert!(
            disabled_config
                .expected_payout_distribution(payout_address)
                .unwrap()
                .is_none()
        );

        let enabled_config = TranslatorConfig::new(
            upstreams,
            "0.0.0.0".to_string(),
            3333,
            difficulty_config,
            2,
            1,
            4,
            true,
            true,
            vec![],
            vec![],
            None,
            None,
        );

        assert!(matches!(
            enabled_config
                .expected_payout_distribution(payout_address)
                .unwrap(),
            Some(PayoutMode::LegacySolo { .. })
        ));
    }

    #[test]
    fn payout_verification_requires_miner_payout_identity() {
        let config = TranslatorConfig::new(
            vec![create_test_upstream()],
            "0.0.0.0".to_string(),
            3333,
            create_test_difficulty_config(),
            2,
            1,
            4,
            true,
            true,
            vec![],
            vec![],
            None,
            None,
        );

        assert!(matches!(
            config
                .expected_payout_distribution("sri/donate/worker")
                .unwrap_err(),
            PayoutModeError::MissingMinerPayout {
                mode: MissingMinerPayoutMode::FullDonation,
                ..
            }
        ));

        assert!(matches!(
            config
                .expected_payout_distribution("invalid_address.worker")
                .unwrap_err(),
            PayoutModeError::MissingMinerPayout {
                mode: MissingMinerPayoutMode::NoPayoutMode,
                ..
            }
        ));
    }

    #[test]
    fn payout_verification_rejects_address_like_typos() {
        let config = TranslatorConfig::new(
            vec![create_test_upstream()],
            "0.0.0.0".to_string(),
            3333,
            create_test_difficulty_config(),
            2,
            1,
            4,
            true,
            true,
            vec![],
            vec![],
            None,
            None,
        );

        assert!(matches!(
            config
                .expected_payout_distribution("bc1q_typo.worker")
                .unwrap_err(),
            PayoutModeError::MissingMinerPayout {
                mode: MissingMinerPayoutMode::NoPayoutMode,
                ..
            }
        ));
    }

    #[test]
    fn test_translator_config_log_dir() {
        let upstreams = vec![create_test_upstream()];
        let difficulty_config = create_test_difficulty_config();

        let mut config = TranslatorConfig::new(
            upstreams,
            "0.0.0.0".to_string(),
            3333,
            difficulty_config,
            2,
            1,
            4,
            false,
            false,
            vec![],
            vec![],
            None,
            None,
        );

        assert!(config.log_dir().is_none());

        let log_path = PathBuf::from("/tmp/logs");
        config.set_log_dir(Some(log_path.clone()));
        assert_eq!(config.log_dir(), Some(log_path.as_path()));

        config.set_log_dir(None);
        assert_eq!(config.log_dir(), Some(log_path.as_path())); // Should remain unchanged
    }

    #[test]
    fn test_multiple_upstreams() {
        let upstream1 = create_test_upstream();
        let mut upstream2 = create_test_upstream();
        upstream2.address = "192.168.1.1".to_string();
        upstream2.port = 5555;

        let upstreams = vec![upstream1, upstream2];
        let difficulty_config = create_test_difficulty_config();

        let config = TranslatorConfig::new(
            upstreams,
            "0.0.0.0".to_string(),
            3333,
            difficulty_config,
            2,
            1,
            4,
            false,
            true,
            vec![],
            vec![],
            None,
            None,
        );

        assert_eq!(config.upstreams.len(), 2);
        assert_eq!(config.upstreams[0].address, "127.0.0.1");
        assert_eq!(config.upstreams[0].port, 4444);
        assert_eq!(config.upstreams[1].address, "192.168.1.1");
        assert_eq!(config.upstreams[1].port, 5555);
    }

    #[test]
    fn test_vardiff_disabled_config() {
        let mut difficulty_config = create_test_difficulty_config();
        difficulty_config.enable_vardiff = false;

        let upstreams = vec![create_test_upstream()];
        let config = TranslatorConfig::new(
            upstreams,
            "0.0.0.0".to_string(),
            3333,
            difficulty_config,
            2,
            1,
            4,
            false,
            false,
            vec![],
            vec![],
            None,
            None,
        );

        assert!(!config.downstream_difficulty_config.enable_vardiff);
        assert!(!config.aggregate_channels);
    }

    #[test]
    fn test_upstream_user_identity_toml_present() {
        let toml = r#"
            address = "127.0.0.1"
            port = 4444
            authority_pubkey = "9bDuixKmZqAJnrmP746n8zU1wyAQRrus7th9dxnkPg6RzQvCnan"
            user_identity = "sri/solo/bc1qtest"
        "#;
        let upstream: Upstream = toml::from_str(toml).unwrap();
        assert_eq!(upstream.user_identity, "sri/solo/bc1qtest");
    }

    #[test]
    fn test_upstream_user_identity_toml_absent_is_rejected() {
        let toml = r#"
            address = "127.0.0.1"
            port = 4444
            authority_pubkey = "9bDuixKmZqAJnrmP746n8zU1wyAQRrus7th9dxnkPg6RzQvCnan"
        "#;
        assert!(toml::from_str::<Upstream>(toml).is_err());
    }

    #[test]
    fn test_upstream_user_identity_toml_empty_string() {
        let toml = r#"
            address = "127.0.0.1"
            port = 4444
            authority_pubkey = "9bDuixKmZqAJnrmP746n8zU1wyAQRrus7th9dxnkPg6RzQvCnan"
            user_identity = ""
        "#;
        let upstream: Upstream = toml::from_str(toml).unwrap();
        assert_eq!(upstream.user_identity, "");
    }

    #[test]
    fn test_multi_upstream_identity_toml() {
        let pubkey = "9bDuixKmZqAJnrmP746n8zU1wyAQRrus7th9dxnkPg6RzQvCnan";
        let toml = format!(
            r#"
            downstream_address = "0.0.0.0"
            downstream_port = 3333
            max_supported_version = 2
            min_supported_version = 2
            downstream_extranonce2_size = 8
            aggregate_channels = false

            [downstream_difficulty_config]
            min_individual_miner_hashrate = 10000000.0
            shares_per_minute = 6.0
            enable_vardiff = false
            job_keepalive_interval_secs = 60

            [[upstreams]]
            address = "127.0.0.1"
            port = 3333
            authority_pubkey = "{pubkey}"
            user_identity = "sri/solo/bc1qprimary"

            [[upstreams]]
            address = "192.168.1.1"
            port = 3333
            authority_pubkey = "{pubkey}"
            user_identity = "bc1qbackup.worker"
            "#
        );
        let config: TranslatorConfig = toml::from_str(&toml).unwrap();
        assert_eq!(config.upstreams.len(), 2);
        assert_eq!(config.upstreams[0].user_identity, "sri/solo/bc1qprimary");
        assert_eq!(config.upstreams[1].user_identity, "bc1qbackup.worker");
        assert!(!config.verify_payout);
    }
}

#[cfg(test)]
mod max_past_jobs_tests {
    /// Every shipped example must document the setting, commented out.
    ///
    /// Commented out matters: it keeps the library default in force for existing
    /// deployments. Absent-means-default is also why `Some(0)` is treated as "no
    /// opinion" rather than a literal zero — a zero cap would evict the job that just
    /// retired and reject the most common late share as `invalid-job-id`.
    ///
    /// The test walks the directory rather than naming files, and asserts it found
    /// some: an earlier version named one file, guessed the name wrong, and passed by
    /// silently doing nothing.
    #[test]
    fn every_example_documents_the_cap_commented_out() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config-examples");
        let mut checked = 0;
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).expect("read config-examples") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "toml") {
                    let text = std::fs::read_to_string(&path).expect("read example");
                    assert!(
                        text.contains("# max_past_jobs"),
                        "{} does not document max_past_jobs (commented out)",
                        path.display()
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 0, "no examples found — the test would be vacuous");
    }

    #[cfg(feature = "iroh-transport")]
    mod pair_invitation {
        use super::super::parse_pair_invitation;

        #[test]
        fn roundtrip_valid_uri() {
            let token = "a".repeat(64);
            let uri = format!(
                "ehash-pair://k51qzi5uqu5dlnodeidsomething/{}/9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72",
                token
            );
            let (node_id, pair_token, pubkey) = parse_pair_invitation(&uri).unwrap();
            assert_eq!(node_id, "k51qzi5uqu5dlnodeidsomething");
            assert_eq!(pair_token, token);
            assert_eq!(
                pubkey,
                "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
            );
        }

        #[test]
        fn rejects_bad_prefix() {
            assert!(parse_pair_invitation("http://foo/bar/baz").is_err());
        }

        #[test]
        fn rejects_wrong_segment_count() {
            assert!(parse_pair_invitation("ehash-pair://a/b").is_err());
            assert!(parse_pair_invitation("ehash-pair://a/b/c/d").is_err());
        }

        #[test]
        fn rejects_bad_token_length() {
            assert!(parse_pair_invitation("ehash-pair://node/short/pubkey").is_err());
        }

        #[test]
        fn rejects_empty_node_id() {
            let token = "a".repeat(64);
            let uri = format!("ehash-pair:///{}/pubkey", token);
            assert!(parse_pair_invitation(&uri).is_err());
        }
    }
}
