//! Defines the structure and parsing logic for command-line arguments.
//!
//! It provides the `Args` struct to hold parsed arguments,
//! and the `from_args` function to parse them from the command line.
use clap::Parser;
use std::path::PathBuf;
use stratum_apps::config_helpers::load_config;
use translator_sv2::{config::TranslatorConfig, error::TproxyErrorKind};

/// Holds the parsed CLI arguments.
#[derive(Parser, Debug)]
#[command(author, version, about = "Translator Proxy", long_about = None)]
pub struct Args {
    #[arg(
        short = 'c',
        long = "config",
        help = "Path to the TOML configuration file",
        default_value = "translator-config.toml"
    )]
    pub config_path: PathBuf,
    #[arg(
        short = 'f',
        long = "log-file",
        help = "Path to the log file. If not set, logs will only be written to stdout."
    )]
    pub log_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Subcommands for the translator CLI.
#[derive(clap::Subcommand, Debug)]
pub enum Command {
    /// Consume an iroh pair invitation URI and display the config values to add.
    #[cfg(feature = "iroh-transport")]
    Pair {
        /// The ehash-pair:// invitation URI to parse.
        uri: String,
    },
}

/// Handle subcommands that should run and exit before starting the translator.
/// Returns `Some(exit_code)` if a subcommand was handled, `None` if the translator
/// should start normally.
#[cfg(feature = "iroh-transport")]
pub fn handle_subcommand(args: &Args) -> Option<i32> {
    match &args.command {
        Some(Command::Pair { uri }) => {
            let config_path = &args.config_path;
            match translator_sv2::config::parse_pair_invitation(uri) {
                Ok((node_id, _pair_token, authority_pubkey)) => {
                    match apply_pair_to_config(config_path, &node_id, &authority_pubkey) {
                        Ok(()) => {
                            println!(
                                "Paired successfully. Updated config: {}",
                                config_path.display()
                            );
                            println!();
                            println!("  authority_pubkey = \"{}\"", authority_pubkey);
                            println!("  iroh_node_id = \"{}\"", node_id);
                            println!("  prefer_transport = \"iroh\"");
                            println!();
                            println!("Restart the translator to connect via iroh.");
                            Some(0)
                        }
                        Err(e) => {
                            eprintln!("Failed to update config file: {}", e);
                            Some(1)
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Failed to parse pair invitation: {}", e);
                    Some(1)
                }
            }
        }
        None => None,
    }
}

/// Apply pairing values to the first `[[upstreams]]` table in the TOML config file.
#[cfg(feature = "iroh-transport")]
fn apply_pair_to_config(
    config_path: &std::path::Path,
    node_id: &str,
    authority_pubkey: &str,
) -> Result<(), String> {
    use toml_edit::DocumentMut;

    let content = std::fs::read_to_string(config_path).map_err(|e| {
        format!(
            "Cannot read config file '{}': {}",
            config_path.display(),
            e
        )
    })?;

    let mut doc: DocumentMut = content.parse::<DocumentMut>().map_err(|e| {
        format!(
            "Cannot parse config file '{}' as TOML: {}",
            config_path.display(),
            e
        )
    })?;

    // Find the first [[upstreams]] array-of-tables entry
    let upstreams = doc
        .get_mut("upstreams")
        .ok_or_else(|| "No [[upstreams]] section found in config file".to_string())?;

    let array = upstreams
        .as_array_of_tables_mut()
        .ok_or_else(|| "'upstreams' is not an array of tables in config file".to_string())?;

    let first = array
        .get_mut(0)
        .ok_or_else(|| "[[upstreams]] array is empty in config file".to_string())?;

    // Set the pairing fields
    first.insert("authority_pubkey", toml_edit::value(authority_pubkey));
    first.insert("iroh_node_id", toml_edit::value(node_id));
    first.insert("prefer_transport", toml_edit::value("iroh"));

    // Write back
    std::fs::write(config_path, doc.to_string()).map_err(|e| {
        format!(
            "Cannot write config file '{}': {}",
            config_path.display(),
            e
        )
    })?;

    Ok(())
}

#[cfg(not(feature = "iroh-transport"))]
pub fn handle_subcommand(args: &Args) -> Option<i32> {
    match &args.command {
        // Command enum has no variants when iroh-transport is disabled,
        // so only None is reachable.
        None => None,
        // Unreachable but required for exhaustiveness with uninhabited enum behind Option.
        Some(_) => unreachable!(),
    }
}

/// Comma-separated list fields of [`TranslatorConfig`] (see `load_config`).
const LIST_KEYS: &[&str] = &[
    "supported_extensions",
    "required_extensions",
    "miner_telemetry.cidrs",
];

/// Externally tagged enum fields of [`TranslatorConfig`] (see `load_config`).
const ENUM_KEYS: &[&str] = &[];

/// Process CLI args, if any.
#[allow(clippy::result_large_err)]
pub fn process_cli_args() -> Result<TranslatorConfig, TproxyErrorKind> {
    // Parse CLI arguments
    let args = Args::parse();

    // Handle subcommands that exit early
    if let Some(code) = handle_subcommand(&args) {
        std::process::exit(code);
    }

    // Env vars prefixed `TPROXY__` override values from the optional TOML file.
    let mut config: TranslatorConfig =
        load_config(&args.config_path, "TPROXY", LIST_KEYS, ENUM_KEYS)?;

    config.set_log_dir(args.log_file);

    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loads a full `TranslatorConfig` from `TPROXY__*` env vars alone,
    /// exercising the list keys registered above and the upstream array
    /// syntax. A structured field that is missing from `LIST_KEYS`/`ENUM_KEYS`
    /// fails this test even when the generic loader tests pass.
    #[test]
    fn translator_config_loads_from_env_only() {
        let vars = [
            ("TPROXY__DOWNSTREAM_ADDRESS", "0.0.0.0"),
            ("TPROXY__DOWNSTREAM_PORT", "34255"),
            ("TPROXY__MAX_SUPPORTED_VERSION", "2"),
            ("TPROXY__MIN_SUPPORTED_VERSION", "2"),
            ("TPROXY__DOWNSTREAM_EXTRANONCE2_SIZE", "4"),
            ("TPROXY__AGGREGATE_CHANNELS", "false"),
            (
                "TPROXY__DOWNSTREAM_DIFFICULTY_CONFIG__MIN_INDIVIDUAL_MINER_HASHRATE",
                "10000000000000.0",
            ),
            (
                "TPROXY__DOWNSTREAM_DIFFICULTY_CONFIG__SHARES_PER_MINUTE",
                "6.0",
            ),
            (
                "TPROXY__DOWNSTREAM_DIFFICULTY_CONFIG__ENABLE_VARDIFF",
                "true",
            ),
            (
                "TPROXY__DOWNSTREAM_DIFFICULTY_CONFIG__JOB_KEEPALIVE_INTERVAL_SECS",
                "60",
            ),
            // Single values must come out as 1-element lists.
            ("TPROXY__SUPPORTED_EXTENSIONS", "2"),
            ("TPROXY__REQUIRED_EXTENSIONS", "2"),
            ("TPROXY__MINER_TELEMETRY__CIDRS", "192.168.1.0/24"),
            ("TPROXY__UPSTREAM_01__ADDRESS", "127.0.0.1"),
            ("TPROXY__UPSTREAM_01__PORT", "34265"),
            (
                "TPROXY__UPSTREAM_01__AUTHORITY_PUBKEY",
                "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72",
            ),
            ("TPROXY__UPSTREAM_01__USER_IDENTITY", "user"),
        ];
        for (key, value) in vars {
            unsafe { std::env::set_var(key, value) };
        }

        let config: TranslatorConfig = load_config(
            "translator-config-does-not-exist.toml",
            "TPROXY",
            LIST_KEYS,
            ENUM_KEYS,
        )
        .expect("load TranslatorConfig from env only");

        assert_eq!(config.supported_extensions, [2]);
        assert_eq!(config.required_extensions, [2]);
        assert_eq!(config.miner_telemetry_cidrs(), ["192.168.1.0/24"]);
        assert_eq!(config.upstreams.len(), 1);
        assert_eq!(config.upstreams[0].port, 34265);
        assert_eq!(config.downstream_port, 34255);

        for (key, _) in vars {
            unsafe { std::env::remove_var(key) };
        }
    }
}
