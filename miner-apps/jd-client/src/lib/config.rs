use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
};
use stratum_apps::{
    config_helpers::{CoinbaseRewardScript, opt_path_from_toml},
    key_utils::{Secp256k1PublicKey, Secp256k1SecretKey},
    stratum_core::bitcoin::{Amount, TxOut},
    tp_type::TemplateProviderType,
    utils::types::{SharesBatchSize, SharesPerMinute},
};

/// Iroh downstream listener configuration.
///
/// When present in the JDC config's `[iroh]` section, the JDC will accept
/// downstream SV2 connections over iroh QUIC in addition to TCP.
#[cfg(feature = "iroh-transport")]
#[derive(Debug, Deserialize, Clone)]
pub struct IrohDownstreamConfig {
    /// Whether the iroh downstream listener is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Path to a 32-byte Ed25519 secret key file. Auto-generated if missing.
    pub secret_key_path: Option<PathBuf>,
    /// Enable BitTorrent mainline DHT discovery (default: true).
    #[serde(default = "default_true")]
    pub discovery_dht: bool,
    /// Enable mDNS local network discovery (default: true).
    #[serde(default = "default_true")]
    pub discovery_local: bool,
}

#[cfg(feature = "iroh-transport")]
fn default_true() -> bool {
    true
}

/// ehash-mint connection configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct EhashMintConfig {
    /// Whether ehash-mint integration is enabled
    #[serde(default)]
    pub enabled: bool,
    /// Address of the ehash-mint Sv2 listener
    pub address: Option<String>,
    /// Port of the ehash-mint Sv2 listener
    pub port: Option<u16>,
    /// Authority public key of the ehash-mint (for Noise authentication)
    pub authority_pubkey: Option<Secp256k1PublicKey>,
    /// Optional path to fallback log file when connection is down and buffer is full.
    /// Defaults to /tmp/ehash-reports-fallback.log
    pub fallback_log_path: Option<PathBuf>,
    /// Timeout in seconds for receiving RegisterChannelPubkey after channel open.
    /// If exceeded, the downstream is disconnected. Defaults to 5 seconds.
    #[serde(default)]
    pub pubkey_timeout_secs: Option<u64>,
}

impl Default for EhashMintConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: None,
            port: None,
            authority_pubkey: None,
            fallback_log_path: None,
            pubkey_timeout_secs: Some(5),
        }
    }
}

impl EhashMintConfig {
    /// Returns the socket address for the ehash-mint if configured.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match (self.enabled, &self.address, self.port) {
            (true, Some(addr), Some(port)) => {
                let addr_str = format!("{}:{}", addr, port);
                addr_str.parse().ok()
            }
            _ => None,
        }
    }

    /// Check if ehash-mint integration is properly configured.
    pub fn is_configured(&self) -> bool {
        self.enabled
            && self.address.is_some()
            && self.port.is_some()
            && self.authority_pubkey.is_some()
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct JobDeclaratorClientConfig {
    // The address on which the JDC will listen for incoming connections when acting as an
    // upstream.
    listening_address: SocketAddr,
    // The maximum supported SV2 protocol version.
    max_supported_version: u16,
    // The minimum supported SV2 protocol version.
    min_supported_version: u16,
    // The public key used by this JDC for noise encryption.
    authority_public_key: Secp256k1PublicKey,
    /// The secret key used by this JDC for noise encryption.
    authority_secret_key: Secp256k1SecretKey,
    /// The validity period (in seconds) for the certificate used in noise.
    cert_validity_sec: u64,
    /// The template provider type that this JDC will use.
    /// Optional in PoolMining mode where templates come from the pool.
    #[serde(default)]
    template_provider_type: Option<TemplateProviderType>,
    /// A list of upstream Job Declarator Servers (JDS) that this JDC can connect to.
    /// JDC can fallover between these upstreams.
    upstreams: Vec<Upstream>,
    /// This is only used during solo-mining when ehash-mint is NOT configured.
    /// When ehash-mint is configured, the coinbase script is received from the mint
    /// via `MintConnectionSetup` and this field is ignored.
    #[serde(default)]
    pub coinbase_reward_script: Option<CoinbaseRewardScript>,
    /// A signature string identifying this JDC instance.
    jdc_signature: String,
    /// The path to the log file where JDC will write logs.
    #[serde(default, deserialize_with = "opt_path_from_toml")]
    log_file: Option<PathBuf>,
    /// Shares per minute
    shares_per_minute: SharesPerMinute,
    /// share batch size
    share_batch_size: SharesBatchSize,
    /// Past jobs retained per channel for late-share validation.
    ///
    /// `None` and `Some(0)` both select the `channels_sv2` default. It is a retention window —
    /// `cap / job rate` — and here the rate is this JDC's own, both toward upstream and toward
    /// its downstreams; see `channels_sv2` for sizing.
    #[serde(default)]
    max_past_jobs: Option<usize>,
    /// JDC mode: FullTemplate, CoinbaseOnly, SoloMining, or PoolMining
    #[serde(deserialize_with = "deserialize_jdc_mode", default)]
    pub mode: ConfigJDCMode,
    /// Protocol extensions that the JDC supports (will accept if requested by downstream clients).
    #[serde(default)]
    supported_extensions: Vec<u16>,
    /// Protocol extensions that the JDC requires (downstream clients must support these).
    #[serde(default)]
    required_extensions: Vec<u16>,
    /// Optional monitoring server bind address
    #[serde(default)]
    monitoring_address: Option<SocketAddr>,
    #[serde(default)]
    monitoring_cache_refresh_secs: Option<u64>,
    #[serde(default)]
    miner_telemetry: MinerTelemetryConfig,
    /// Minimum rollable extranonce bytes JDC reserves for future extended downstreams on its
    /// single upstream channel (fixed at first open). Defaults to
    /// [`DEFAULT_RESERVED_DOWNSTREAM_ROLLABLE_EXTRANONCE_SIZE`] (8) when omitted; set higher if
    /// downstreams may request more.
    #[serde(default = "default_reserved_downstream_rollable_extranonce_size")]
    reserved_downstream_rollable_extranonce_size: u8,
    /// ehash-mint configuration for ecash integration
    #[serde(default)]
    ehash_mint: EhashMintConfig,
    /// Developer mode: skips share PoW validation (UNSAFE for production).
    #[serde(default)]
    developer_mode: bool,
    /// Interval in minutes between developer mode warnings (default: 5).
    #[serde(default = "default_developer_mode_warning_interval_mins")]
    developer_mode_warning_interval_mins: u64,
    /// Optional iroh transport configuration for the downstream listener.
    /// When present and `enabled = true`, the JDC accepts SV2 connections
    /// over iroh QUIC alongside its TCP listener.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    iroh: Option<IrohDownstreamConfig>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MinerTelemetryConfig {
    /// Private IPv4 CIDRs to scan for miner management interfaces.
    #[serde(default)]
    pub cidrs: Vec<String>,
}

/// Default value used by
/// [`JobDeclaratorClientConfig::reserved_downstream_rollable_extranonce_size`]
/// when the config file does not specify one.
pub const DEFAULT_RESERVED_DOWNSTREAM_ROLLABLE_EXTRANONCE_SIZE: u8 = 8;

fn default_reserved_downstream_rollable_extranonce_size() -> u8 {
    DEFAULT_RESERVED_DOWNSTREAM_ROLLABLE_EXTRANONCE_SIZE
}

fn default_developer_mode_warning_interval_mins() -> u64 {
    5
}

impl JobDeclaratorClientConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listening_address: SocketAddr,
        protocol_config: ProtocolConfig,
        shares_per_minute: SharesPerMinute,
        shares_batch_size: SharesBatchSize,
        pool_config: PoolConfig,
        cert_validity_sec: u64,
        template_provider_type: TemplateProviderType,
        upstreams: Vec<Upstream>,
        jdc_signature: String,
        jdc_mode: Option<ConfigJDCMode>,
        supported_extensions: Vec<u16>,
        required_extensions: Vec<u16>,
        monitoring_address: Option<SocketAddr>,
        monitoring_cache_refresh_secs: Option<u64>,
        reserved_downstream_rollable_extranonce_size: Option<u8>,
    ) -> Self {
        Self {
            listening_address,
            // Programmatic construction takes the library default; use
            // `set_max_past_jobs` to override, as the file-based path does via serde.
            max_past_jobs: None,
            max_supported_version: protocol_config.max_supported_version,
            min_supported_version: protocol_config.min_supported_version,
            authority_public_key: pool_config.authority_public_key,
            authority_secret_key: pool_config.authority_secret_key,
            cert_validity_sec,
            template_provider_type: Some(template_provider_type),
            upstreams,
            coinbase_reward_script: Some(protocol_config.coinbase_reward_script),
            jdc_signature,
            log_file: None,
            shares_per_minute,
            share_batch_size: shares_batch_size,
            mode: jdc_mode.unwrap_or_default(),
            supported_extensions,
            required_extensions,
            monitoring_address,
            monitoring_cache_refresh_secs,
            miner_telemetry: MinerTelemetryConfig::default(),
            reserved_downstream_rollable_extranonce_size:
                reserved_downstream_rollable_extranonce_size
                    .unwrap_or(DEFAULT_RESERVED_DOWNSTREAM_ROLLABLE_EXTRANONCE_SIZE),
            ehash_mint: EhashMintConfig::default(),
            developer_mode: false,
            developer_mode_warning_interval_mins: default_developer_mode_warning_interval_mins(),
            #[cfg(feature = "iroh-transport")]
            iroh: None,
        }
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

    /// Returns the ehash-mint configuration.
    pub fn ehash_mint(&self) -> &EhashMintConfig {
        &self.ehash_mint
    }

    /// Returns the timeout in seconds for receiving RegisterChannelPubkey.
    pub fn ehash_pubkey_timeout_secs(&self) -> Option<u64> {
        self.ehash_mint.pubkey_timeout_secs
    }

    /// Returns the listening address of the Job Declarator Client.
    pub fn listening_address(&self) -> &SocketAddr {
        &self.listening_address
    }

    /// Returns the list of upstreams.
    ///
    /// JDC will try to fallback to the next upstream in case of failure of the current one.
    pub fn upstreams(&self) -> &Vec<Upstream> {
        &self.upstreams
    }

    /// Returns the authority public key.
    pub fn authority_public_key(&self) -> &Secp256k1PublicKey {
        &self.authority_public_key
    }

    /// Returns the authority secret key.
    pub fn authority_secret_key(&self) -> &Secp256k1SecretKey {
        &self.authority_secret_key
    }

    /// Returns the certificate validity in seconds.
    pub fn cert_validity_sec(&self) -> u64 {
        self.cert_validity_sec
    }

    /// Returns the template provider type (if configured).
    pub fn template_provider_type(&self) -> Option<&TemplateProviderType> {
        self.template_provider_type.as_ref()
    }

    /// Returns the minimum supported version.
    pub fn min_supported_version(&self) -> u16 {
        self.min_supported_version
    }

    /// Returns the maximum supported version.
    pub fn max_supported_version(&self) -> u16 {
        self.max_supported_version
    }

    /// Returns the JDC signature.
    pub fn jdc_signature(&self) -> &str {
        &self.jdc_signature
    }

    pub fn get_txout(&self) -> TxOut {
        let script_pubkey = self
            .coinbase_reward_script
            .as_ref()
            .expect("coinbase_reward_script must be set when ehash-mint is not configured")
            .script_pubkey()
            .to_owned();
        TxOut {
            value: Amount::from_sat(0),
            script_pubkey,
        }
    }

    pub fn log_file(&self) -> Option<&Path> {
        self.log_file.as_deref()
    }
    pub fn set_log_file(&mut self, log_file: Option<PathBuf>) {
        if let Some(log_file) = log_file {
            self.log_file = Some(log_file);
        }
    }

    pub fn shares_per_minute(&self) -> SharesPerMinute {
        self.shares_per_minute
    }

    pub fn share_batch_size(&self) -> SharesBatchSize {
        self.share_batch_size
    }

    /// Past jobs retained per channel, or `None` to use the `channels_sv2` default.
    pub fn max_past_jobs(&self) -> Option<usize> {
        self.max_past_jobs
    }

    /// Overrides the retained past-jobs cap. For tests and for deployments that vary it
    /// between otherwise-identical instances.
    pub fn set_max_past_jobs(&mut self, max_past_jobs: Option<usize>) {
        self.max_past_jobs = max_past_jobs;
    }

    /// Returns the supported extensions.
    pub fn supported_extensions(&self) -> &[u16] {
        &self.supported_extensions
    }

    /// Returns the required extensions.
    pub fn required_extensions(&self) -> &[u16] {
        &self.required_extensions
    }

    /// Rollable extranonce bytes reserved for future extended downstreams (same as the config
    /// field).
    pub fn reserved_downstream_rollable_extranonce_size(&self) -> u8 {
        self.reserved_downstream_rollable_extranonce_size
    }

    /// Returns whether developer mode is enabled.
    pub fn is_developer_mode(&self) -> bool {
        self.developer_mode
    }

    /// Returns the developer mode warning interval in minutes.
    pub fn developer_mode_warning_interval_mins(&self) -> u64 {
        self.developer_mode_warning_interval_mins
    }

    /// Returns the iroh downstream listener configuration (if present).
    #[cfg(feature = "iroh-transport")]
    pub fn iroh_downstream(&self) -> Option<&IrohDownstreamConfig> {
        self.iroh.as_ref()
    }
}

#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
pub enum ConfigJDCMode {
    #[default]
    FullTemplate,
    CoinbaseOnly,
    SoloMining,
    PoolMining,
}

impl std::str::FromStr for ConfigJDCMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "FULLTEMPLATE" => Ok(ConfigJDCMode::FullTemplate),
            "COINBASEONLY" => Ok(ConfigJDCMode::CoinbaseOnly),
            "SOLOMINING" => Ok(ConfigJDCMode::SoloMining),
            "POOLMINING" => Ok(ConfigJDCMode::PoolMining),
            _ => Err(format!(
                "unknown JDC mode `{s}`, expected FullTemplate, CoinbaseOnly, SoloMining, PoolMining"
            )),
        }
    }
}

fn deserialize_jdc_mode<'de, D>(deserializer: D) -> Result<ConfigJDCMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: String = String::deserialize(deserializer)?;
    ConfigJDCMode::from_str(&s).map_err(serde::de::Error::custom)
}

/// Represents pool specific encryption keys.
pub struct PoolConfig {
    authority_public_key: Secp256k1PublicKey,
    authority_secret_key: Secp256k1SecretKey,
}

impl PoolConfig {
    /// Creates a new instance of [`PoolConfig`].
    pub fn new(
        authority_public_key: Secp256k1PublicKey,
        authority_secret_key: Secp256k1SecretKey,
    ) -> Self {
        Self {
            authority_public_key,
            authority_secret_key,
        }
    }
}

/// Represent protocol versioning the JDC supports.
pub struct ProtocolConfig {
    // The maximum supported SV2 protocol version.
    max_supported_version: u16,
    // The minimum supported SV2 protocol version.
    min_supported_version: u16,
    // A coinbase output to be included in block templates.
    coinbase_reward_script: CoinbaseRewardScript,
}

impl ProtocolConfig {
    // Creates a new instance of [`ProtocolConfig`].
    pub fn new(
        max_supported_version: u16,
        min_supported_version: u16,
        coinbase_reward_script: CoinbaseRewardScript,
    ) -> Self {
        Self {
            max_supported_version,
            min_supported_version,
            coinbase_reward_script,
        }
    }
}

/// Represents necessary fields required to connect to JDS
#[derive(Debug, Deserialize, Clone)]
pub struct Upstream {
    // The public key of the upstream pool's authority for authentication.
    pub authority_pubkey: Secp256k1PublicKey,
    // The address of the upstream pool's main server.
    pub pool_address: String,
    pub pool_port: u16,
    // The network address of the JDS (optional in PoolMining mode).
    #[serde(default)]
    pub jds_address: Option<String>,
    #[serde(default)]
    pub jds_port: Option<u16>,
    #[serde(default)]
    pub user_identity: Option<String>,

    /// Optional iroh `NodeId` (base32 lowercase) of the upstream pool's iroh
    /// listener (`sv2/pool/0`). Required when `prefer_transport = "iroh"`;
    /// ignored otherwise.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub iroh_pool_node_id: Option<String>,

    /// Optional iroh `NodeId` (base32 lowercase) of the upstream JDS's iroh
    /// listener (`sv2/jds/0`). Required when `prefer_transport = "iroh"`;
    /// ignored otherwise.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub iroh_jds_node_id: Option<String>,

    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub iroh_relay_url: Option<String>,

    /// Per-upstream transport selection. An upstream is one transport — set
    /// `iroh` to dial via iroh (requires `iroh_pool_node_id` /
    /// `iroh_jds_node_id`), otherwise leave unset for TCP. To reach the same
    /// physical peer over both transports configure two `[[upstreams]]`
    /// entries.
    #[cfg(feature = "iroh-transport")]
    #[serde(default)]
    pub prefer_transport: PreferTransport,
}

impl Upstream {
    /// Creates a new instance of [`Upstream`].
    pub fn new(
        authority_pubkey: Secp256k1PublicKey,
        pool_address: String,
        pool_port: u16,
        jds_address: String,
        jds_port: u16,
        user_identity: String,
    ) -> Self {
        Self {
            authority_pubkey,
            pool_address,
            pool_port,
            jds_address: Some(jds_address),
            jds_port: Some(jds_port),
            user_identity: Some(user_identity),
            #[cfg(feature = "iroh-transport")]
            iroh_pool_node_id: None,
            #[cfg(feature = "iroh-transport")]
            iroh_jds_node_id: None,
            #[cfg(feature = "iroh-transport")]
            iroh_relay_url: None,
            #[cfg(feature = "iroh-transport")]
            prefer_transport: PreferTransport::default(),
        }
    }
}

/// Per-peer transport selection. An upstream is one transport — TCP or iroh,
/// no fallback. Operators who want both for the same physical peer configure
/// two `[[upstreams]]` entries.
#[cfg(feature = "iroh-transport")]
#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreferTransport {
    /// TCP only. The default.
    #[default]
    Tcp,
    /// Iroh only.
    Iroh,
}

/// Optional iroh transport configuration for the JDC→TP outbound dial.
///
/// Lives at the JDC config top level (alongside `template_provider_type`)
/// rather than inside the [`stratum_apps::tp_type::TemplateProviderType`]
/// enum so this branch's diff against `stratum-apps` stays minimal — adding
/// fields to `TemplateProviderType` would touch a shared upstream type.
#[cfg(feature = "iroh-transport")]
#[derive(Debug, Deserialize, Clone, Default)]
pub struct TemplateProviderIrohConfig {
    /// iroh `NodeId` (base32 lowercase) of the TP's iroh listener
    /// (`sv2/tp/0`). Required when `prefer_transport = "iroh"`.
    #[serde(default)]
    pub iroh_node_id: Option<String>,
    /// Relay URL hint for the TP dial. Falls back to the per-upstream
    /// `iroh_relay_url` of the active upstream when unset, then to global
    /// discovery.
    #[serde(default)]
    pub iroh_relay_url: Option<String>,
    /// Per-TP transport preference.
    #[serde(default)]
    pub prefer_transport: PreferTransport,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBKEY: &str = "9bDuixKmZqAJnrmP746n8zU1wyAQRrus7th9dxnkPg6RzQvCnan";

    #[test]
    fn config_jdc_mode_from_str_rejects_unknown_strings() {
        let r = ConfigJDCMode::from_str("InvalidMode");
        assert!(
            r.is_err(),
            "expected Err for unknown ConfigJDCMode string, got Ok({r:?})"
        );
    }

    #[test]
    fn test_upstream_user_identity_toml_present() {
        let toml = format!(
            r#"
            authority_pubkey = "{TEST_PUBKEY}"
            pool_address = "127.0.0.1"
            pool_port = 3333
            jds_address = "127.0.0.1"
            jds_port = 3334
            user_identity = "bc1qfallback.worker"
            "#
        );
        let upstream: Upstream = toml::from_str(&toml).unwrap();
        assert_eq!(upstream.user_identity.unwrap(), "bc1qfallback.worker");
    }

    #[test]
    fn test_upstream_user_identity_toml_absent() {
        // ehash: user_identity, jds_address and jds_port are optional (PoolMining mode has
        // no JDS; the user identity falls back to the default when absent).
        let toml = format!(
            r#"
            authority_pubkey = "{TEST_PUBKEY}"
            pool_address = "127.0.0.1"
            pool_port = 3333
            "#
        );
        let upstream: Upstream = toml::from_str(&toml).unwrap();
        assert!(upstream.user_identity.is_none());
    }

    #[test]
    fn test_upstream_user_identity_toml_empty_string() {
        let toml = format!(
            r#"
            authority_pubkey = "{TEST_PUBKEY}"
            pool_address = "127.0.0.1"
            pool_port = 3333
            jds_address = "127.0.0.1"
            jds_port = 3334
            user_identity = ""
            "#
        );
        let upstream: Upstream = toml::from_str(&toml).unwrap();
        assert_eq!(upstream.user_identity.unwrap(), "");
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
}
