use ehash_core::parse_hpub_from_username;
use stratum_apps::stratum_core::sv1_api::{
    client_to_server, json_rpc,
    server_to_client::{self, Notify},
    utils::{Extranonce, HexU32Be},
    IsServer,
};
use tracing::{debug, error, info, warn};

use crate::{
    error, is_aggregated,
    sv1::{downstream::SubmitShareWithChannelId, sv1_server::tlv_compatible_username, Sv1Server},
    utils::{validate_sv1_share, AGGREGATED_CHANNEL_ID},
};

// Implements `IsServer` for `Sv1Server` to handle the Sv1 messages.
#[cfg_attr(not(test), hotpath::measure_all)]
impl IsServer<'static> for Sv1Server {
    fn handle_configure(
        &mut self,
        client_id: Option<usize>,
        request: &client_to_server::Configure,
    ) -> (Option<server_to_client::VersionRollingParams>, Option<bool>) {
        let downstream_id = client_id.expect("Downstream id should exist");

        info!("Received mining.configure from SV1 downstream");
        debug!(
            "Downstream {downstream_id}: mining.configure = {:?}",
            request
        );

        let downstream = self
            .downstreams
            .get(&downstream_id)
            .expect("Downstream should exist");

        downstream.downstream_data.super_safe_lock(|data| {
            data.version_rolling_mask = request
                .version_rolling_mask()
                .map(|mask| HexU32Be(mask & 0x1FFFE000));

            data.version_rolling_min_bit = request.version_rolling_min_bit_count();

            debug!(
                "Negotiated version_rolling_mask: {:?}",
                data.version_rolling_mask
            );

            let params = server_to_client::VersionRollingParams::new(
                data.version_rolling_mask.clone().unwrap_or(HexU32Be(0)),
                data.version_rolling_min_bit.clone().unwrap_or(HexU32Be(0)),
            )
            .expect(
                "Invalid version rolling params: \
                 automatic mask selection is not supported",
            );

            (Some(params), Some(false))
        })
    }

    fn handle_subscribe(
        &self,
        client_id: Option<usize>,
        request: &client_to_server::Subscribe,
    ) -> Vec<(String, String)> {
        let downstream_id = client_id.expect("Downstream id should exist");

        info!("Received mining.subscribe from Sv1 downstream");
        debug!("Down: Handling mining.subscribe: {:?}", request);

        let set_difficulty_sub = (
            "mining.set_difficulty".to_string(),
            downstream_id.to_string(),
        );

        let notify_sub = (
            "mining.notify".to_string(),
            "ae6812eb4cd7735a302a8a9dd95cf71f".to_string(),
        );

        vec![set_difficulty_sub, notify_sub]
    }

    fn handle_authorize(
        &self,
        client_id: Option<usize>,
        request: &client_to_server::Authorize,
    ) -> bool {
        let downstream_id = client_id.expect("Downstream id should exist");
        info!("Received mining.authorize from Sv1 downstream {downstream_id}");
        debug!("Down: Handling mining.authorize: {:?}", request);

        // Validate that the username contains a valid hpub before the period
        // Expected format: "hpub1..." or "hpub1....worker_suffix"
        let username = &request.name;
        match parse_hpub_from_username(username) {
            Some(pubkey) => {
                info!(
                    "Down: Valid hpub found in authorize request: {}",
                    pubkey.to_bech32()
                );
                true
            }
            None => {
                warn!(
                    "Down: Invalid or missing hpub in authorize request. Username: '{}'. \
                     Expected format: 'hpub1<bech32_data>' or 'hpub1<bech32_data>.worker_suffix'",
                    username
                );
                // For now, still allow - log warning but don't reject
                // This allows non-ehash miners to connect
                true
            }
        }
    }

    fn handle_submit(
        &self,
        client_id: Option<usize>,
        request: &client_to_server::Submit<'static>,
    ) -> bool {
        let downstream_id = client_id.expect("Downstream id should exist");

        let downstream = self
            .downstreams
            .get(&downstream_id)
            .expect("Downstream should exist");

        let job_id = &request.job_id;

        let Some(channel_id) = downstream
            .downstream_data
            .super_safe_lock(|data| data.channel_id)
        else {
            return false;
        };

        let channel_id = if is_aggregated() {
            AGGREGATED_CHANNEL_ID
        } else {
            channel_id
        };

        // Look up the job by job_id. In developer mode, if not found, fall back to the
        // most recent valid job. This allows simulated miners (like mujina with --force-rate)
        // that use fake job_ids to still submit shares for testing.
        let developer_mode = self.config.downstream_difficulty_config.is_developer_mode();

        let job = self.sv1_server_data.super_safe_lock(|data| {
            // First, try to find the job by exact job_id match
            let exact_match = data
                .aggregated_valid_jobs
                .as_ref()
                .and_then(|jobs| jobs.iter().find(|j| &j.job_id == job_id))
                .or_else(|| {
                    data.non_aggregated_valid_jobs
                        .as_ref()
                        .and_then(|jobs| jobs.get(&channel_id))
                        .and_then(|jobs| jobs.iter().find(|j| &j.job_id == job_id))
                })
                .cloned();

            if exact_match.is_some() {
                return exact_match;
            }

            // In developer mode, fall back to the most recent valid job
            #[cfg(feature = "developer_mode")]
            if developer_mode {
                let fallback = data
                    .aggregated_valid_jobs
                    .as_ref()
                    .and_then(|jobs| jobs.last())
                    .or_else(|| {
                        data.non_aggregated_valid_jobs
                            .as_ref()
                            .and_then(|jobs| jobs.get(&channel_id))
                            .and_then(|jobs| jobs.last())
                    })
                    .cloned();

                if fallback.is_some() {
                    debug!(
                        "Developer mode: job_id {} not found, using fallback job for channel {}",
                        job_id, channel_id
                    );
                }
                return fallback;
            }

            None
        });

        let find_job =
            |jobs: &[Notify<'static>]| jobs.iter().find(|j| j.job_id == *job_id).cloned();

        let job = self
            .valid_sv1_jobs
            .get(&channel_id)
            .and_then(|jobs| find_job(jobs.as_ref()));

        let Some(job) = job else {
            return false;
        };

        // Suppress unused variable warning when developer_mode feature is not enabled
        let _ = developer_mode;

        downstream.downstream_data.super_safe_lock(|data| {
            let channel_id = match data.channel_id {
                Some(id) => id,
                None => {
                    error!(
                        "Cannot submit share: channel_id is None \
                         (waiting for OpenExtendedMiningChannelSuccess)"
                    );
                    return false;
                }
            };

            info!(
                "Received mining.submit from SV1 downstream for channel id: {}",
                channel_id
            );

            // Check if developer mode is enabled (skips PoW validation for testing).
            // Developer mode is a compile-time feature that must be explicitly enabled.
            // When enabled, shares with valid job_ids are accepted without PoW verification.
            // This is useful for simulated miners that don't produce real proof-of-work.
            let developer_mode = self.config.downstream_difficulty_config.is_developer_mode();

            let is_valid = if developer_mode {
                // Log periodic warning about developer mode being active
                self.log_developer_mode_warning();
                debug!("Developer mode: skipping PoW validation for share");
                true
            } else {
                validate_sv1_share(
                    request,
                    data.target,
                    data.extranonce1.clone().into(),
                    data.version_rolling_mask.clone(),
                    job,
                )
                .unwrap_or(false)
            };

            if !is_valid {
                error!("Invalid share for channel id: {}", channel_id);
                return false;
            }

            data.pending_share = Some(SubmitShareWithChannelId {
                channel_id,
                downstream_id,
                share: request.clone(),
                extranonce: data.extranonce1.clone().into(),
                extranonce2_len: data.extranonce2_len,
                version_rolling_mask: data.version_rolling_mask.clone(),
                job_version: data.last_job_version_field,
            });

            true
        })
    }

    /// Indicates to the server that the client supports the mining.set_extranonce method.
    fn handle_extranonce_subscribe(&self) {}

    /// Checks if a Downstream role is authorized.
    fn is_authorized(&self, client_id: Option<usize>, name: &str) -> bool {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self
            .downstreams
            .get(&downstream_id)
            .expect("Downstream should exist");
        downstream
            .downstream_data
            .super_safe_lock(|data| data.authorized_worker_name == *name)
    }

    /// Authorizes a Downstream role.
    fn authorize(&mut self, client_id: Option<usize>, name: &str) {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self
            .downstreams
            .get(&downstream_id)
            .expect("Downstream should exist");

        let is_authorized = self.is_authorized(client_id, name);
        downstream.downstream_data.super_safe_lock(|data| {
            if !is_authorized {
                data.authorized_worker_name = name.to_string();
            }
            data.user_identity = tlv_compatible_username(name).to_string();
            debug!(
                "Down: Set user_identity to '{}' for downstream {}",
                data.user_identity, downstream_id
            );
        });
    }

    /// Sets the `extranonce1` field sent in the SV1 `mining.notify` message to the value specified
    /// by the SV2 `OpenExtendedMiningChannelSuccess` message sent from the Upstream role.
    fn set_extranonce1(
        &mut self,
        client_id: Option<usize>,
        _extranonce1: Option<Extranonce<'static>>,
    ) -> Extranonce<'static> {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self.downstreams.get(&downstream_id).unwrap();
        downstream
            .downstream_data
            .super_safe_lock(|data| data.extranonce1.clone())
    }

    /// Returns the `Downstream`'s `extranonce1` value.
    fn extranonce1(&self, client_id: Option<usize>) -> Extranonce<'static> {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self.downstreams.get(&downstream_id).unwrap();
        downstream
            .downstream_data
            .super_safe_lock(|data| data.extranonce1.clone())
    }

    /// Sets the `extranonce2_size` field sent in the SV1 `mining.notify` message to the value
    /// specified by the SV2 `OpenExtendedMiningChannelSuccess` message sent from the Upstream role.
    fn set_extranonce2_size(
        &mut self,
        client_id: Option<usize>,
        _extra_nonce2_size: Option<usize>,
    ) -> usize {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self.downstreams.get(&downstream_id).unwrap();
        downstream
            .downstream_data
            .super_safe_lock(|data| data.extranonce2_len)
    }

    /// Returns the `Downstream`'s `extranonce2_size` value.
    fn extranonce2_size(&self, client_id: Option<usize>) -> usize {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self.downstreams.get(&downstream_id).unwrap();
        downstream
            .downstream_data
            .super_safe_lock(|data| data.extranonce2_len)
    }

    /// Returns the version rolling mask.
    fn version_rolling_mask(&self, client_id: Option<usize>) -> Option<HexU32Be> {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self.downstreams.get(&downstream_id)?;
        downstream
            .downstream_data
            .super_safe_lock(|data| data.version_rolling_mask.clone())
    }

    /// Sets the version rolling mask.
    fn set_version_rolling_mask(&mut self, client_id: Option<usize>, mask: Option<HexU32Be>) {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self
            .downstreams
            .get(&downstream_id)
            .expect("Downstream should exist");

        downstream
            .downstream_data
            .super_safe_lock(|data| data.version_rolling_mask = mask)
    }

    /// Sets the minimum version rolling bit.
    fn set_version_rolling_min_bit(&mut self, client_id: Option<usize>, mask: Option<HexU32Be>) {
        let downstream_id = client_id.expect("Downstream id should exist");
        let downstream = self
            .downstreams
            .get(&downstream_id)
            .expect("Downstream should exist");
        downstream
            .downstream_data
            .super_safe_lock(|data| data.version_rolling_min_bit = mask)
    }

    fn notify(
        &'_ mut self,
        _client_id: Option<usize>,
    ) -> Result<json_rpc::Message, stratum_apps::stratum_core::sv1_api::error::Error<'_>> {
        warn!("notify() called on Sv1Server - this method is not implemented for Sv1Server");
        Err(
            stratum_apps::stratum_core::sv1_api::error::Error::UnexpectedMessage(
                "notify".to_string(),
            ),
        )
    }
}
