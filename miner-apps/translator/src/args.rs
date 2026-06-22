//! Defines the structure and parsing logic for command-line arguments.
//!
//! It provides the `Args` struct to hold parsed arguments,
//! and the `from_args` function to parse them from the command line.
use clap::Parser;
use ext_config::{Config, File, FileFormat};
use std::path::PathBuf;
use tracing::error;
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

/// Process CLI args, if any.
#[allow(clippy::result_large_err)]
pub fn process_cli_args() -> Result<TranslatorConfig, TproxyErrorKind> {
    // Parse CLI arguments
    let args = Args::parse();

    // Handle subcommands that exit early
    if let Some(code) = handle_subcommand(&args) {
        std::process::exit(code);
    }

    // Build configuration from the provided file path
    let config_path = args.config_path.to_str().ok_or_else(|| {
        error!("Invalid configuration path.");
        TproxyErrorKind::BadCliArgs
    })?;

    let settings = Config::builder()
        .add_source(File::new(config_path, FileFormat::Toml))
        .build()?;

    // Deserialize settings into TranslatorConfig
    let mut config = settings.try_deserialize::<TranslatorConfig>()?;

    config.set_log_dir(args.log_file);

    Ok(config)
}
