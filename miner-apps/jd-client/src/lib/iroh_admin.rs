//! Iroh administration: pair invitation generation and URI parsing.
//!
//! An invitation URI encodes everything a translator needs to pair with this JDC:
//!
//!   `ehash-pair://<jdc_node_id>/<pair_token>/<authority_pubkey>`
//!
//! The JDC operator generates one via CLI or monitoring HTTP, hands it to the
//! miner (paste, QR, etc.), and the translator consumes it to complete pairing.

use stratum_apps::network_helpers::iroh::admission::AdmissionHandle;
use tracing::info;

use crate::config::IrohDownstreamConfig;

/// A parsed pair invitation containing all fields needed to connect.
#[derive(Debug, Clone)]
pub struct PairInvitation {
    pub node_id: String,
    pub pair_token: String,
    pub authority_pubkey: String,
}

impl PairInvitation {
    /// Format as the canonical URI: `ehash-pair://<node_id>/<token>/<pubkey>`
    pub fn to_uri(&self) -> String {
        format!(
            "ehash-pair://{}/{}/{}",
            self.node_id, self.pair_token, self.authority_pubkey
        )
    }

    /// Parse an invitation URI back into its components.
    pub fn from_uri(uri: &str) -> Result<Self, String> {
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

        if pair_token.len() != 64 {
            return Err(format!(
                "pair token must be 64 hex chars, got {}",
                pair_token.len()
            ));
        }

        Ok(Self {
            node_id,
            pair_token,
            authority_pubkey,
        })
    }
}

/// Generate a pair invitation for a remote translator to connect to this JDC.
///
/// Reads the JDC's iroh identity (creating it if needed) to derive the NodeId,
/// generates a single-use pair token via the admission handle, and returns the
/// full invitation URI.
pub async fn generate_pair_invitation(
    iroh_config: &IrohDownstreamConfig,
    admission: &AdmissionHandle,
    authority_pubkey: &str,
) -> Result<PairInvitation, String> {
    let secret_key_path = iroh_config
        .secret_key_path
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("./jdc-iroh-secret.ed25519"));

    // Read the node ID from the key file without binding an endpoint.
    let node_id = read_node_id_from_key(&secret_key_path)?;

    let pair_token = admission.generate_pair_token();

    info!(
        node_id = %node_id,
        "Generated pair invitation (token valid for 10 minutes)"
    );

    Ok(PairInvitation {
        node_id,
        pair_token,
        authority_pubkey: authority_pubkey.to_string(),
    })
}

/// Read the iroh NodeId from the secret key file (or generate the key if missing).
pub fn read_node_id_from_key(path: &std::path::Path) -> Result<String, String> {
    use stratum_apps::network_helpers::iroh::identity;

    let secret_key = identity::load_or_generate(path)
        .map_err(|e| format!("Failed to load iroh identity: {e}"))?;
    let node_id = secret_key.public();
    Ok(node_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_roundtrip() {
        let inv = PairInvitation {
            node_id: "k51qzi5uqu5dlnodeidsomething".to_string(),
            pair_token: "a".repeat(64),
            authority_pubkey: "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72".to_string(),
        };

        let uri = inv.to_uri();
        assert!(uri.starts_with("ehash-pair://"));

        let parsed = PairInvitation::from_uri(&uri).unwrap();
        assert_eq!(parsed.node_id, inv.node_id);
        assert_eq!(parsed.pair_token, inv.pair_token);
        assert_eq!(parsed.authority_pubkey, inv.authority_pubkey);
    }

    #[test]
    fn parse_rejects_bad_prefix() {
        assert!(PairInvitation::from_uri("http://foo/bar/baz").is_err());
    }

    #[test]
    fn parse_rejects_wrong_segment_count() {
        assert!(PairInvitation::from_uri("ehash-pair://a/b").is_err());
        assert!(PairInvitation::from_uri("ehash-pair://a/b/c/d").is_err());
    }

    #[test]
    fn parse_rejects_bad_token_length() {
        let uri = "ehash-pair://node/short/pubkey";
        assert!(PairInvitation::from_uri(uri).is_err());
    }
}
