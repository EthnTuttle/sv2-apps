use clap::Parser;
use jd_client_sv2::JobDeclaratorClient;
use stratum_apps::config_helpers::logging::init_logging;

use crate::args::{Args, Command, process_cli_args};

mod args;

#[cfg(all(feature = "hotpath-alloc", not(test)))]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    inner_main().await;
}

#[cfg(not(all(feature = "hotpath-alloc", not(test))))]
#[tokio::main]
async fn main() {
    inner_main().await;
}

#[cfg_attr(not(test), hotpath::main(limit = 0))]
async fn inner_main() {
    let cli = Args::parse();

    // Handle subcommands that exit early before full JDC startup.
    if let Some(command) = &cli.command {
        match command {
            Command::NodeId => {
                handle_node_id(&cli);
            }
        }
    }

    let jdc_config = process_cli_args().unwrap_or_else(|e| {
        eprintln!("Job Declarator Client config error: {e}");
        std::process::exit(1);
    });

    init_logging(jdc_config.log_file());

    let jdc = JobDeclaratorClient::new(jdc_config);
    tokio::spawn({
        let jdc = jdc.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tracing::info!("Ctrl+C received — initiating graceful shutdown...");
                jdc.shutdown().await;
            }
        }
    });

    if jdc.start().await.is_err() {
        std::process::exit(1);
    }
}

/// Handle the `node-id` subcommand: load config, extract iroh identity, print NodeId, exit.
#[cfg(feature = "iroh-transport")]
fn handle_node_id(cli: &Args) {
    use ext_config::{Config, File, FileFormat};
    use jd_client_sv2::{config::JobDeclaratorClientConfig, iroh_admin};

    let config_path = cli.config_path.to_str().unwrap_or_else(|| {
        eprintln!("Invalid configuration path.");
        std::process::exit(1);
    });

    let settings = Config::builder()
        .add_source(File::new(config_path, FileFormat::Toml))
        .build()
        .unwrap_or_else(|e| {
            eprintln!("Failed to load config: {e}");
            std::process::exit(1);
        });

    let config = settings
        .try_deserialize::<JobDeclaratorClientConfig>()
        .unwrap_or_else(|e| {
            eprintln!("Failed to parse config: {e}");
            std::process::exit(1);
        });

    let iroh_config = config.iroh_downstream().unwrap_or_else(|| {
        eprintln!("No [iroh] section found in config (iroh-transport feature required).");
        std::process::exit(1);
    });

    let secret_key_path = iroh_config
        .secret_key_path
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("./jdc-iroh-secret.ed25519"));

    let node_id = iroh_admin::read_node_id_from_key(&secret_key_path).unwrap_or_else(|e| {
        eprintln!("Failed to read iroh NodeId: {e}");
        std::process::exit(1);
    });

    println!("{node_id}");
    std::process::exit(0);
}

#[cfg(not(feature = "iroh-transport"))]
fn handle_node_id(_cli: &Args) {
    eprintln!("The `node-id` subcommand requires the `iroh-transport` feature.");
    std::process::exit(1);
}
