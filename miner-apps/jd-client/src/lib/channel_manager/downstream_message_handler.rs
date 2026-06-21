use std::sync::atomic::Ordering;

use stratum_apps::{
    stratum_core::{
        binary_sv2::Str0255,
        bitcoin::{
            hashes::{sha256d, Hash},
            Amount, Target,
        },
        channels_sv2::{
            client,
            outputs::deserialize_outputs,
            server::{
                error::{ExtendedChannelError, StandardChannelError},
                extended::ExtendedChannel,
                jobs::job_store::DefaultJobStore,
                share_accounting::{ShareValidationError, ShareValidationResult},
                standard::StandardChannel,
            },
            Vardiff, VardiffState,
        },
        extensions_sv2::{
            UserIdentity, EXTENSION_TYPE_WORKER_HASHRATE_TRACKING, TLV_FIELD_TYPE_USER_IDENTITY,
        },
        handlers_sv2::{HandleMiningMessagesFromClientAsync, SupportedChannelTypes},
        job_declaration_sv2::PushSolution,
        mining_sv2::*,
        parsers_sv2::{AnyMessage, JobDeclaration, Mining, TemplateDistribution, Tlv, TlvField},
        template_distribution_sv2::SubmitSolution,
    },
    utils::types::Sv2Frame,
};
use tracing::{debug, error, info, warn};

use crate::{
    channel_manager::{
        ChannelManager, ChannelManagerIo, SharesOrderedByDiff, SOLO_FULL_EXTRANONCE_SIZE,
    },
    ehash_mint::{PendingChannelShares, PendingShareData, ShareReportData},
    error::{self, JDCError, JDCErrorKind},
    jd_mode::{get_jd_mode, JdMode},
    utils::{add_share_to_cache, create_close_channel_msg},
};

/// `RouteMessageTo` is an abstraction used to route protocol messages
/// to the appropriate subsystem connected to the JDC.
///
/// Instead of manually handling routing logic for each message type,
/// this enum provides a unified interface. Each variant represents
/// a possible destination:
///
/// - [`RouteMessageTo::Upstream`] → For messages intended for the upstream.
/// - [`RouteMessageTo::JobDeclarator`] → For job declaration messages sent to the JDS.
/// - [`RouteMessageTo::TemplateProvider`] → For template distribution messages sent to the template
///   provider.
/// - [`RouteMessageTo::Downstream`] → For messages destined to a specific downstream client,
///   identified by its `u32` downstream ID.
#[derive(Clone)]
pub enum RouteMessageTo<'a> {
    /// Route to the upstream (mining) channel.
    Upstream(Mining<'a>),
    /// Route to the job declarator subsystem.
    JobDeclarator(JobDeclaration<'a>),
    /// Route to the template provider subsystem.
    TemplateProvider(TemplateDistribution<'a>),
    /// Route to a specific downstream client by ID, along with its mining message.
    Downstream((usize, Mining<'a>)),
}

impl<'a> From<Mining<'a>> for RouteMessageTo<'a> {
    fn from(value: Mining<'a>) -> Self {
        Self::Upstream(value)
    }
}

impl<'a> From<JobDeclaration<'a>> for RouteMessageTo<'a> {
    fn from(value: JobDeclaration<'a>) -> Self {
        Self::JobDeclarator(value)
    }
}

impl<'a> From<TemplateDistribution<'a>> for RouteMessageTo<'a> {
    fn from(value: TemplateDistribution<'a>) -> Self {
        Self::TemplateProvider(value)
    }
}

impl<'a> From<(usize, Mining<'a>)> for RouteMessageTo<'a> {
    fn from(value: (usize, Mining<'a>)) -> Self {
        Self::Downstream(value)
    }
}

#[cfg_attr(not(test), hotpath::measure_all)]
impl RouteMessageTo<'_> {
    /// Forwards the message to its corresponding destination channel.
    ///
    /// The result of this method can generally be ignored. A send failure
    /// typically indicates that one end of the channel is no longer present,
    /// which can occur during disconnections or lifecycle transitions.
    /// Such conditions are handled elsewhere by the system’s lifecycle
    /// and error management logic.
    ///
    /// The routing is handled as follows:
    /// - [`RouteMessageTo::Downstream`] → Sends the mining message to the specified downstream
    ///   client.
    /// - [`RouteMessageTo::Upstream`] → Forwards mining message upstream. In solo mode,
    ///   upstream-directed messages should not be produced.
    /// - [`RouteMessageTo::JobDeclarator`] → Sends the job declaration message to the JDS.
    /// - [`RouteMessageTo::TemplateProvider`] → Sends the template distribution message to the
    ///   template provider.
    pub async fn forward(self, channel_manager_io: &ChannelManagerIo) -> Result<(), JDCErrorKind> {
        match self {
            RouteMessageTo::Downstream((downstream_id, message)) => {
                let sender = channel_manager_io
                    .downstream_sender
                    .super_safe_lock(|map| map.get(&downstream_id).cloned());
                if let Some(sender) = sender {
                    sender.send((message.into_static(), None)).await?;
                } else {
                    debug!("Dropping message for downstream {downstream_id}: no longer connected");
                }
            }
            RouteMessageTo::Upstream(message) => {
                let message_static = message.into_static();
                let sv2_frame: Sv2Frame = AnyMessage::Mining(message_static).try_into()?;
                channel_manager_io.upstream_sender.send(sv2_frame).await?;
            }
            RouteMessageTo::JobDeclarator(message) => {
                channel_manager_io
                    .jd_sender
                    .send(message.into_static())
                    .await?;
            }
            RouteMessageTo::TemplateProvider(message) => {
                channel_manager_io
                    .tp_sender
                    .send(message.into_static())
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg_attr(not(test), hotpath::measure_all)]
impl HandleMiningMessagesFromClientAsync for ChannelManager {
    type Error = JDCError<error::ChannelManager>;

    fn get_negotiated_extensions_with_client(
        &self,
        client_id: Option<usize>,
    ) -> Result<Vec<u16>, Self::Error> {
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");
        self.channel_manager_data.super_safe_lock(|data| {
            let Some(downstream) = data.downstream.get(&downstream_id) else {
                return Err(JDCError::disconnect(
                    JDCErrorKind::DownstreamNotFound(downstream_id),
                    downstream_id,
                ));
            };
            downstream
                .downstream_data
                .super_safe_lock(|data| Ok(data.negotiated_extensions.clone()))
        })
    }

    fn get_channel_type_for_client(&self, _client_id: Option<usize>) -> SupportedChannelTypes {
        SupportedChannelTypes::GroupAndExtended
    }
    fn is_work_selection_enabled_for_client(&self, _client_id: Option<usize>) -> bool {
        false
    }
    fn is_client_authorized(
        &self,
        _client_id: Option<usize>,
        _user_identity: &Str0255,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    // Handles a `CloseChannel` message:
    // - Look up the downstream associated with the given `channel_id`.
    // - If found, remove the channel from its `extended_channels` and `standard_channels`.
    // - If not found, return an appropriate error.
    async fn handle_close_channel(
        &mut self,
        client_id: Option<usize>,
        msg: CloseChannel<'_>,
        _tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        info!("Received: {}", msg);
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");
        self.channel_manager_data
            .super_safe_lock(|channel_manager_data| {
                let Some(downstream) = channel_manager_data.downstream.get(&downstream_id) else {
                    error!(
                        "No downstream with channel_id: {:?} and downstream_id: {:?}, found",
                        msg.channel_id, downstream_id
                    );
                    return Err(JDCError::disconnect(
                        JDCErrorKind::DownstreamNotFound(downstream_id),
                        downstream_id,
                    ));
                };
                downstream.downstream_data.super_safe_lock(|data| {
                    data.extended_channels.remove(&msg.channel_id);
                    data.standard_channels.remove(&msg.channel_id);
                });
                channel_manager_data
                    .vardiff
                    .remove(&(downstream_id, msg.channel_id).into());
                Ok(())
            })
    }

    // Handles an `OpenStandardMiningChannel` message from a downstream.
    //
    // Steps:
    // 1. Parse the `downstream_id` from the `user_identity`.
    // 2. Create a new `StandardChannel` for the downstream.
    // 3. Ensure a valid `GroupChannel` exists (create one if needed).
    // 4. Apply the latest future template and prevhash to both group and standard channels.
    // 5. Send the following messages back to the downstream:
    //    - `OpenStandardMiningChannelSuccess`
    //    - `NewMiningJob`
    //    - `SetNewPrevHash`
    // 6. Update the downstream state, including:
    //    - Channel manager mappings
    //    - Standard and group channel registrations
    //    - Vardiff state
    //
    // Returns an error if any step fails, such as missing templates, invalid identity,
    // or failure to apply updates to channels.
    async fn handle_open_standard_mining_channel(
        &mut self,
        client_id: Option<usize>,
        msg: OpenStandardMiningChannel<'_>,
        _tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        let request_id = msg.get_request_id_as_u32();
        let user_identity = msg.user_identity.as_utf8_or_hex();
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");

        let coinbase_outputs = self
            .channel_manager_data
            .super_safe_lock(|data| data.coinbase_outputs.clone());

        let mut coinbase_outputs = deserialize_outputs(coinbase_outputs)
            .map_err(|_| JDCError::shutdown(JDCErrorKind::ChannelManagerHasBadCoinbaseOutputs))?;

        info!(downstream_id, "Received: {}", msg);

        let build_error = |code: &str| {
            Mining::OpenMiningChannelError(OpenMiningChannelError {
                request_id,
                error_code: code.to_string().try_into().expect("valid error code"),
            })
        };

        let messages: Vec<RouteMessageTo> =
            self.channel_manager_data
                .super_safe_lock(|channel_manager_data| {
                    let Some(last_future_template) =
                        channel_manager_data.last_future_template.clone()
                    else {
                        error!("Missing last_future_template, cannot open channel");
                        return Err(JDCError::disconnect(
                            JDCErrorKind::FutureTemplateNotPresent,
                            downstream_id,
                        ));
                    };

                    let Some(last_new_prev_hash) = channel_manager_data.last_new_prev_hash.clone()
                    else {
                        error!("Missing last_new_prev_hash, cannot open channel");
                        return Err(JDCError::disconnect(
                            JDCErrorKind::LastNewPrevhashNotFound,
                            downstream_id,
                        ));
                    };

                    let Some(downstream) = channel_manager_data.downstream.get(&downstream_id)
                    else {
                        error!(downstream_id, "Downstream not registered");
                        return Err(JDCError::disconnect(
                            JDCErrorKind::DownstreamNotFound(downstream_id),
                            downstream_id,
                        ));
                    };

                    coinbase_outputs[0].value =
                        Amount::from_sat(last_future_template.coinbase_tx_value_remaining);

                    downstream.downstream_data.super_safe_lock(|data| {
                        let mut messages: Vec<RouteMessageTo> = vec![];

                        let nominal_hash_rate = msg.nominal_hash_rate;
                        let requested_max_target = Target::from_le_bytes(
                            msg.max_target.inner_as_ref().try_into().unwrap(),
                        );

                        let group_channel_id = data.group_channel.get_group_channel_id();

                        let standard_channel_id =
                            data.channel_id_factory.fetch_add(1, Ordering::Relaxed);

                        let extranonce_prefix = match channel_manager_data
                            .extranonce_allocator
                            .allocate_standard()
                        {
                            Ok(p) => p,
                            Err(e) => {
                                error!(?e, "Failed to get extranonce prefix");
                                return Err(JDCError::shutdown(e));
                            }
                        };

                        let job_store = DefaultJobStore::new();
                        let mut standard_channel =
                            match StandardChannel::new_for_job_declaration_client(
                                standard_channel_id,
                                user_identity.to_string(),
                                extranonce_prefix,
                                requested_max_target,
                                nominal_hash_rate,
                                self.share_batch_size,
                                self.shares_per_minute,
                                job_store,
                                channel_manager_data.pool_tag_string.clone(),
                                self.miner_tag_string.clone(),
                            ) {
                                Ok(channel) => channel,
                                Err(e) => {
                                    error!(?e, "Failed to create standard channel");
                                    return match e {
                                        StandardChannelError::OpenChannelInvalidNominalHashrate(
                                            code,
                                        ) => Ok(vec![(downstream_id, build_error(code)).into()]),
                                        other => Err(JDCError::disconnect(other, downstream_id)),
                                    };
                                }
                            };

                        let extranonce_prefix_size = standard_channel.get_extranonce_prefix().len();

                        let open_standard_mining_channel_success =
                            OpenStandardMiningChannelSuccess {
                                request_id: msg.request_id.clone(),
                                channel_id: standard_channel_id,
                                target: standard_channel.get_target().to_le_bytes().into(),
                                extranonce_prefix: standard_channel
                                    .get_extranonce_prefix()
                                    .to_vec()
                                    .try_into()
                                    .map_err(JDCError::shutdown)?,
                                group_channel_id,
                            }
                            .into_static();

                        messages.push(
                            (
                                downstream_id,
                                Mining::OpenStandardMiningChannelSuccess(
                                    open_standard_mining_channel_success,
                                ),
                            )
                                .into(),
                        );

                        if let Err(e) = standard_channel
                            .on_new_template(last_future_template.clone(), coinbase_outputs.clone())
                        {
                            error!(?e, "Failed to apply template to standard channel");
                            return Err(JDCError::shutdown(e));
                        }

                        let future_standard_job_id = standard_channel
                            .get_future_job_id_from_template_id(last_future_template.template_id)
                            .expect("future job id must exist");

                        let future_standard_job = standard_channel
                            .get_future_job(future_standard_job_id)
                            .expect("future job must exist");

                        let future_standard_job_message =
                            future_standard_job.get_job_message().clone().into_static();

                        messages.push(
                            (
                                downstream_id,
                                Mining::NewMiningJob(future_standard_job_message),
                            )
                                .into(),
                        );

                        let prev_hash = last_new_prev_hash.prev_hash.clone();
                        let header_timestamp = last_new_prev_hash.header_timestamp;
                        let n_bits = last_new_prev_hash.n_bits;
                        let set_new_prev_hash_mining = SetNewPrevHash {
                            channel_id: standard_channel_id,
                            job_id: future_standard_job_id,
                            prev_hash,
                            min_ntime: header_timestamp,
                            nbits: n_bits,
                        };

                        if let Err(e) =
                            standard_channel.on_set_new_prev_hash(last_new_prev_hash.clone())
                        {
                            error!(?e, "Failed to apply prevhash to standard channel");
                            return Err(JDCError::shutdown(e));
                        }
                        messages.push(
                            (
                                downstream_id,
                                Mining::SetNewPrevHash(set_new_prev_hash_mining),
                            )
                                .into(),
                        );

                        let vardiff =
                            VardiffState::new().expect("Vardiff state should instantiate.");

                        channel_manager_data
                            .vardiff
                            .insert((downstream_id, standard_channel_id).into(), vardiff);
                        data.standard_channels
                            .insert(standard_channel_id, standard_channel);

                        channel_manager_data
                            .downstream_channel_id_and_job_id_to_template_id
                            .insert(
                                (downstream_id, standard_channel_id, future_standard_job_id).into(),
                                last_future_template.template_id,
                            );
                        if !data.require_std_job {
                            data.group_channel
                                .add_channel_id(standard_channel_id, extranonce_prefix_size)
                                .map_err(|e| {
                                    error!("Failed to add channel id to group channel: {:?}", e);
                                    JDCError::shutdown(e)
                                })?;
                        }

                        Ok(messages)
                    })
                })?;

        for message in messages {
            // A send can only fail if the receiver side of the channel is closed.
            // Since this is an unbounded channel, it cannot fail due to capacity
            // limits (which would only apply to bounded channels).
            if let Err(e) = message.forward(&self.channel_manager_io).await {
                tracing::error!("Failed to forward message {e:?}");
            }
        }

        Ok(())
    }

    // Handles an `OpenExtendedMiningChannel` request from a downstream.
    //
    // Workflow:
    // 1. Extract the `downstream_id` from `user_identity`.
    // 2. Create a new `ExtendedChannel` with the requested parameters.
    // 3. Send back to the downstream:
    //    - `OpenExtendedMiningChannelSuccess`
    //    - `NewExtendedMiningJob` (based on the latest future template)
    //    - `SetNewPrevHash` (to immediately activate the job)
    // 4. Update internal state, including:
    //    - Extended channel registry
    //    - Downstream/channel mappings
    //    - Vardiff state
    //
    // Returns an error if the downstream is missing, template/prevhash are unavailable,
    // or if extended channel creation fails.
    async fn handle_open_extended_mining_channel(
        &mut self,
        client_id: Option<usize>,
        msg: OpenExtendedMiningChannel<'_>,
        _tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        let user_identity = msg.user_identity.as_utf8_or_hex();
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");

        info!(downstream_id, "Received: {}", msg);
        let request_id = msg.get_request_id_as_u32();

        if get_jd_mode() == JdMode::PoolMining {
            return self
                .handle_open_extended_mining_channel_pool_mining(
                    downstream_id, request_id, &user_identity, &msg,
                )
                .await;
        }

        let nominal_hash_rate = msg.nominal_hash_rate;
        let requested_max_target =
            Target::from_le_bytes(msg.max_target.inner_as_ref().try_into().unwrap());
        let requested_min_rollable_extranonce_size = msg.min_extranonce_size;

        let build_error = |code: &str| {
            Mining::OpenMiningChannelError(OpenMiningChannelError {
                request_id,
                error_code: code.to_string().try_into().expect("valid error code"),
            })
        };

        let messages = self
            .channel_manager_data
            .super_safe_lock(|channel_manager_data| {
                let Some(last_future_template) = channel_manager_data.last_future_template.clone()
                else {
                    error!("No template to share");
                    return Err(JDCError::disconnect(
                        JDCErrorKind::FutureTemplateNotPresent,
                        downstream_id,
                    ));
                };

                let Some(last_new_prev_hash) = channel_manager_data.last_new_prev_hash.clone()
                else {
                    error!("No prevhash in system");
                    return Err(JDCError::disconnect(
                        JDCErrorKind::LastNewPrevhashNotFound,
                        downstream_id,
                    ));
                };

                let Some(downstream) = channel_manager_data.downstream.get_mut(&downstream_id)
                else {
                    error!(downstream_id, "Downstream not found");
                    return Err(JDCError::disconnect(
                        JDCErrorKind::DownstreamNotFound(downstream_id),
                        downstream_id,
                    ));
                };

                downstream.downstream_data.super_safe_lock(|data| {
                    if data.require_std_job {
                        return Ok(vec![(
                            downstream_id,
                            build_error(ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS),
                        )
                        .into()])
                    }

                    let mut messages: Vec<RouteMessageTo> = vec![];
                    let extended_channel_id =
                        data.channel_id_factory.fetch_add(1, Ordering::Relaxed);

                    let extranonce_prefix = match channel_manager_data
                            .extranonce_allocator
                            .allocate_extended(requested_min_rollable_extranonce_size.into())
                        {
                            Ok(p) => p,
                            Err(e) => {
                                error!(?e, "Extranonce prefix error");
                                return Ok(vec![(
                                    downstream_id,
                                    build_error(
                                        ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE,
                                    ),
                                )
                                    .into()]);
                            }
                        };
                        let job_store = DefaultJobStore::new();

                        let full_extranonce_size = channel_manager_data
                            .upstream_channel
                            .as_ref()
                            .map(|channel| channel.get_full_extranonce_size())
                            // Default to SOLO_FULL_EXTRANONCE_SIZE if upstream channel is not
                            // present (solo mining mode)
                            .unwrap_or(SOLO_FULL_EXTRANONCE_SIZE as usize);

                        let rollable_extranonce_size =
                            full_extranonce_size - extranonce_prefix.len();

                        let mut extended_channel =
                            match ExtendedChannel::new_for_job_declaration_client(
                                extended_channel_id,
                                user_identity.to_string(),
                                extranonce_prefix,
                                requested_max_target,
                                nominal_hash_rate,
                                true,
                                rollable_extranonce_size as u16,
                                self.share_batch_size,
                                self.shares_per_minute,
                                job_store,
                                channel_manager_data.pool_tag_string.clone(),
                                self.miner_tag_string.clone(),
                            ) {
                                Ok(c) => c,
                                Err(e) => {
                                    error!(?e, "Failed to create ExtendedChannel");
                                    return match e {
                                        ExtendedChannelError::OpenChannelInvalidNominalHashrate(code) => Ok(vec![(
                                            downstream_id,
                                            build_error(code),
                                        )
                                            .into()]),
                                        other => Err(JDCError::disconnect(other, downstream_id)),
                                    };
                                }
                            };

                        let group_channel_id = data.group_channel.get_group_channel_id();

                        let open_extended_mining_channel_success =
                            OpenExtendedMiningChannelSuccess {
                                request_id,
                                channel_id: extended_channel_id,
                                target: extended_channel.get_target().to_le_bytes().into(),
                                extranonce_prefix: extended_channel
                                    .get_extranonce_prefix()
                                    .to_vec()
                                    .try_into()
                                    .expect("valid extranonce prefix"),
                                extranonce_size: extended_channel.get_rollable_extranonce_size(),
                                group_channel_id,
                            }
                            .into_static();

                        let full_extranonce_size = extended_channel.get_full_extranonce_size();

                        messages.push(
                            (
                                downstream_id,
                                Mining::OpenExtendedMiningChannelSuccess(
                                    open_extended_mining_channel_success,
                                ),
                            )
                                .into(),
                        );

                        let mut coinbase_outputs = match deserialize_outputs(
                            channel_manager_data.coinbase_outputs.clone(),
                        ) {
                            Ok(outputs) => outputs,
                            Err(_) => {
                                return Err(JDCError::shutdown(
                                    JDCErrorKind::ChannelManagerHasBadCoinbaseOutputs,
                                ))
                            }
                        };
                        coinbase_outputs[0].value =
                            Amount::from_sat(last_future_template.coinbase_tx_value_remaining);

                        // create a future extended job based on the last future template
                        if let Err(e) = extended_channel
                            .on_new_template(last_future_template.clone(), coinbase_outputs)
                        {
                            error!(?e, "Failed to apply template to extended channel");
                            return Err(JDCError::shutdown(e));
                        }

                        let future_extended_job_id = extended_channel
                            .get_future_job_id_from_template_id(last_future_template.template_id)
                            .expect("future job id must exist");
                        let future_extended_job = extended_channel
                            .get_future_job(future_extended_job_id)
                            .expect("future job must exist");

                        let future_extended_job_message =
                            future_extended_job.get_job_message().clone().into_static();

                        // send this future job as new job message
                        // to be immediately activated with the subsequent SetNewPrevHash message
                        messages.push(
                            (
                                downstream_id,
                                Mining::NewExtendedMiningJob(future_extended_job_message),
                            )
                                .into(),
                        );

                        // SetNewPrevHash activates the future job on the extended channel.
                        // Only attempt activation when the template IDs match; after an orphan
                        // they may differ (the chain tip changed but the last future template was
                        // for the pre-orphan block). In the mismatch case we register the channel
                        // without activating it — the next NewTemplate+SetNewPrevHash pair sent
                        // by the template provider will activate it via handle_set_new_prev_hash.
                        if last_future_template.template_id == last_new_prev_hash.template_id {
                            let prev_hash = last_new_prev_hash.prev_hash.clone();
                            let header_timestamp = last_new_prev_hash.header_timestamp;
                            let n_bits = last_new_prev_hash.n_bits;
                            let set_new_prev_hash_mining = SetNewPrevHash {
                                channel_id: extended_channel_id,
                                job_id: future_extended_job_id,
                                prev_hash,
                                min_ntime: header_timestamp,
                                nbits: n_bits,
                            };
                            if let Err(e) = extended_channel.on_set_new_prev_hash(last_new_prev_hash) {
                                error!(?e, "Failed to set prevhash on extended channel");
                                return Err(JDCError::shutdown(e));
                            }
                            messages.push(
                                (
                                    downstream_id,
                                    Mining::SetNewPrevHash(set_new_prev_hash_mining),
                                )
                                    .into(),
                            );
                        } else {
                            warn!(
                                "open_extended_channel: template_id mismatch \
                                 (future={} prevhash={}); channel registered without activation. \
                                 SetNewPrevHash will arrive with the next block.",
                                last_future_template.template_id, last_new_prev_hash.template_id
                            );
                        }

                        let vardiff = VardiffState::new().expect("Vardiff should instantiate.");
                        data.extended_channels
                            .insert(extended_channel_id, extended_channel);

                        channel_manager_data
                            .downstream_channel_id_and_job_id_to_template_id
                            .insert(
                                (downstream_id, extended_channel_id, future_extended_job_id).into(),
                                last_future_template.template_id,
                            );
                        channel_manager_data
                            .vardiff
                            .insert((downstream_id, extended_channel_id).into(), vardiff);

                        data.group_channel
                            .add_channel_id(extended_channel_id, full_extranonce_size)
                            .map_err(|e| {
                                error!("Failed to add channel id to group channel: {:?}", e);
                                JDCError::shutdown(e)
                            })?;

                        Ok(messages)
                    })
            })?;

        for message in messages {
            // A send can only fail if the receiver side of the channel is closed.
            // Since this is an unbounded channel, it cannot fail due to capacity
            // limits (which would only apply to bounded channels).
            if let Err(e) = message.forward(&self.channel_manager_io).await {
                tracing::error!("Failed to forward message {e:?}");
            }
        }

        Ok(())
    }

    // Handles an `UpdateChannel` message from a downstream.
    //
    // Workflow:
    // 1. Update the target for the corresponding downstream channel (standard or extended).
    //    - On success, reply with a `SetTarget`.
    //    - On failure, return an `UpdateChannelError`.
    // 2. Recompute aggregate downstream state:
    //    - Sum all downstream nominal hashrates.
    //    - Determine the minimum target across all downstream channels.
    // 3. Propagate the update upstream by sending an `UpdateChannel` with the aggregated hashrate
    //    and minimum target.
    //
    // Returns an error if the downstream channel is missing or update
    // validation fails.
    async fn handle_update_channel(
        &mut self,
        client_id: Option<usize>,
        msg: UpdateChannel<'_>,
        _tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        info!("Received: {}", msg);
        let channel_id = msg.channel_id;
        let new_nominal_hash_rate = msg.nominal_hash_rate;
        let requested_maximum_target =
            Target::from_le_bytes(msg.maximum_target.inner_as_ref().try_into().unwrap());
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");

        let messages = self
            .channel_manager_data
            .super_safe_lock(|channel_manager_data| {
                let mut messages: Vec<RouteMessageTo> = vec![];

                if let Some(downstream) = channel_manager_data.downstream.get_mut(&downstream_id) {
                    messages.extend_from_slice(&downstream.downstream_data.super_safe_lock(
                        |data| {
                            let mut messages: Vec<RouteMessageTo> = vec![];

                            let build_error = |code: &str| {
                                error!(channel_id, error_code = code, "UpdateChannelError");
                                Mining::UpdateChannelError(UpdateChannelError {
                                    channel_id,
                                    error_code: code
                                        .to_string()
                                        .try_into()
                                        .expect("valid error code"),
                                })
                            };

                            if let Some(standard_channel) =
                                data.standard_channels.get_mut(&channel_id)
                            {
                                let update_channel = standard_channel.update_channel(
                                    new_nominal_hash_rate,
                                    Some(requested_maximum_target),
                                );
                                let new_target = standard_channel.get_target();

                                if let Err(e) = update_channel {
                                    error!(channel_id, ?e, "StandardChannel update failed");

                                    let err_code = match e {
                                    StandardChannelError::UpdateChannelInvalidNominalHashrate(
                                        code,
                                    ) => code,
                                    _ => "internal-error",
                                };
                                    if err_code == "internal-error" {
                                        warn!("Failed to update standard channel {channel_id}");
                                    } else {
                                        return vec![(downstream_id, build_error(err_code)).into()];
                                    }
                                }

                                messages.push(
                                    (
                                        downstream_id,
                                        Mining::SetTarget(SetTarget {
                                            channel_id,
                                            maximum_target: new_target.to_le_bytes().into(),
                                        }),
                                    )
                                        .into(),
                                );
                            } else if let Some(extended_channel) =
                                data.extended_channels.get_mut(&channel_id)
                            {
                                let update_channel = extended_channel.update_channel(
                                    new_nominal_hash_rate,
                                    Some(requested_maximum_target),
                                );
                                let new_target = extended_channel.get_target();

                                if let Err(e) = update_channel {
                                    error!(channel_id, ?e, "ExtendedChannel update failed");
                                    let err_code = match e {
                                    ExtendedChannelError::UpdateChannelInvalidNominalHashrate(
                                        code,
                                    ) => code,
                                    _ => "internal-error",
                                };
                                    if err_code == "internal-error" {
                                        warn!("Failed to update extended channel {channel_id}");
                                    } else {
                                        return vec![(downstream_id, build_error(err_code)).into()];
                                    }
                                }

                                messages.push(
                                    (
                                        downstream_id,
                                        Mining::SetTarget(SetTarget {
                                            channel_id,
                                            maximum_target: new_target.to_le_bytes().into(),
                                        }),
                                    )
                                        .into(),
                                );
                            } else {
                                error!("UpdateChannelError: invalid-channel-id");
                                return vec![(
                                    downstream_id,
                                    build_error(ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID),
                                )
                                    .into()];
                            }

                            messages
                        },
                    ));
                }

                let mut downstream_hashrate = 0.0;
                let mut min_target = Target::from_le_bytes([0xff; 32]);

                for (_, downstream) in channel_manager_data.downstream.iter() {
                    downstream.downstream_data.super_safe_lock(|data| {
                        let mut update_from_channel = |hashrate: f32, target: &Target| {
                            downstream_hashrate += hashrate;
                            min_target = std::cmp::min(*target, min_target);
                        };

                        for (_, channel) in data.standard_channels.iter() {
                            update_from_channel(
                                channel.get_nominal_hashrate(),
                                channel.get_target(),
                            );
                        }

                        for (_, channel) in data.extended_channels.iter() {
                            update_from_channel(
                                channel.get_nominal_hashrate(),
                                channel.get_target(),
                            );
                        }
                    });
                }

                if let Some(ref mut upstream_channel) = channel_manager_data.upstream_channel {
                    debug!(
                        "Checking upstream channel {} with hashrate {} and target {:?}",
                        upstream_channel.get_channel_id(),
                        upstream_channel.get_nominal_hashrate(),
                        upstream_channel.get_target()
                    );

                    // Update the upstream channel's nominal hashrate to reflect
                    // the aggregated downstream hashrate
                    upstream_channel.set_nominal_hashrate(downstream_hashrate);

                    info!("Sending update channel message upstream");
                    messages.push(
                        Mining::UpdateChannel(UpdateChannel {
                            channel_id: upstream_channel.get_channel_id(),
                            nominal_hash_rate: downstream_hashrate,
                            maximum_target: min_target.to_le_bytes().into(),
                        })
                        .into(),
                    )
                }

                messages
            });

        for message in messages {
            // A send can only fail if the receiver side of the channel is closed.
            // Since this is an unbounded channel, it cannot fail due to capacity
            // limits (which would only apply to bounded channels).
            if let Err(e) = message.forward(&self.channel_manager_io).await {
                tracing::error!("Failed to forward message {e:?}");
            }
        }

        Ok(())
    }

    // Handles a `SubmitSharesStandard` message from a downstream.
    //
    // Steps:
    // 1. Validate the share against the downstream channel.
    //    - On error, respond with `SubmitSharesError`.
    //    - On success, acknowledge with `SubmitSharesSuccess` (and optionally a block found).
    //
    // 2. If the share is valid, attempt to forward it upstream:
    //    - Translate the share into an upstream `SubmitSharesExtended`.
    //    - Validate with the upstream channel.
    //    - Forward valid shares (or block solutions) upstream.
    async fn handle_submit_shares_standard(
        &mut self,
        client_id: Option<usize>,
        msg: SubmitSharesStandard,
        _tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        info!("Received SubmitSharesStandard");
        let channel_id = msg.channel_id;
        let downstream_job_id = msg.job_id;
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");

        // Capture developer_mode before entering the closure
        let developer_mode = self.is_developer_mode();
        if developer_mode {
            self.log_developer_mode_warning();
            debug!("Developer mode: skipping PoW validation for standard share");
        }

        let build_error = |code: &str| {
            Mining::SubmitSharesError(SubmitSharesError {
                channel_id,
                sequence_number: msg.sequence_number,
                error_code: code.to_string().try_into().expect("valid error code"),
            })
        };

        let messages = self.channel_manager_data.super_safe_lock(|channel_manager_data| {
            let Some(downstream) = channel_manager_data.downstream.get_mut(&downstream_id) else {
                warn!("No downstream found for downstream_id={downstream_id}");
                return Err(JDCError::disconnect(JDCErrorKind::DownstreamNotFound(downstream_id), downstream_id));
            };
            let Some(prev_hash) = channel_manager_data.last_new_prev_hash.as_ref() else {
                warn!("No prev_hash available yet, ignoring share");
                return Err(JDCError::disconnect(JDCErrorKind::LastNewPrevhashNotFound, downstream_id));
            };

            downstream.downstream_data.super_safe_lock(|data| {
                let mut messages: Vec<RouteMessageTo> = vec![];

                let Some(standard_channel) = data.standard_channels.get_mut(&channel_id) else {
                    error!(
                        "SubmitSharesError: channel_id: {channel_id}, sequence_number: {}, error_code: {}",
                        msg.sequence_number, ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID
                    );
                    return Ok(vec![(
                        downstream_id,
                        build_error(ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID),
                    )
                        .into()]);
                };

                let Some(vardiff) = channel_manager_data.vardiff.get_mut(&(downstream_id, channel_id).into()) else {
                    return Ok(vec![(downstream_id, Mining::CloseChannel(create_close_channel_msg(channel_id, "invalid-channel-id"))).into()]);
                };
                vardiff.increment_shares_since_last_update();

                // In developer mode, skip PoW validation and treat share as valid
                let res = if developer_mode {
                    Ok(ShareValidationResult::Valid(Hash::all_zeros()))
                } else {
                    standard_channel.validate_share(msg.clone())
                };
                let mut is_downstream_share_valid = false;
                let mut downstream_share_hash: Option<sha256d::Hash> = None;
                let mut ehash_share_hash: Option<[u8; 32]> = None;
                let mut ehash_block_found = false;
                match res {
                    Ok(ShareValidationResult::Valid(share_hash)) => {
                        let share_accounting = standard_channel.get_share_accounting();
                        if share_accounting.should_acknowledge() {
                            let success = SubmitSharesSuccess {
                                channel_id,
                                last_sequence_number: share_accounting.get_last_share_sequence_number(),
                                new_submits_accepted_count: share_accounting.get_last_batch_accepted(),
                                new_shares_sum: share_accounting.get_last_batch_work_sum(),
                            };
                            info!("SubmitSharesStandard on downstream channel: {} ✅", success);
                            messages.push((downstream.downstream_id, Mining::SubmitSharesSuccess(success)).into());
                        } else {
                            info!(
                                "SubmitSharesStandard on downstream channel: valid share | channel_id: {}, sequence_number: {}, share_hash: {} ☑️",
                                channel_id, msg.sequence_number, share_hash
                            );
                        }
                        downstream_share_hash = Some(share_hash);
                        is_downstream_share_valid = true;
                        ehash_share_hash = Some(share_hash.to_byte_array());
                    }
                    Ok(ShareValidationResult::BlockFound(share_hash, template_id, coinbase)) => {
                        info!("SubmitSharesStandard on downstream channel: 💰 Block Found!!! 💰{share_hash}");
                        downstream_share_hash = Some(share_hash);
                        is_downstream_share_valid = true;
                        ehash_share_hash = Some(share_hash.to_byte_array());
                        ehash_block_found = get_jd_mode() == JdMode::SoloMining;
                        if let Some(template_id) = template_id {
                            info!("SubmitSharesStandard: Propagating solution to the Template Provider.");
                            let solution = SubmitSolution {
                                template_id,
                                version: msg.version,
                                header_timestamp: msg.ntime,
                                header_nonce: msg.nonce,
                                coinbase_tx: coinbase.try_into().map_err(JDCError::shutdown)?,
                            };

                            messages.push(TemplateDistribution::SubmitSolution(solution.clone()).into());
                        }
                        let share_accounting = standard_channel.get_share_accounting().clone();
                        let success = SubmitSharesSuccess {
                            channel_id,
                            last_sequence_number: share_accounting.get_last_share_sequence_number(),
                            new_submits_accepted_count: share_accounting.get_last_batch_accepted(),
                            new_shares_sum: share_accounting.get_last_batch_work_sum(),
                        };
                        messages.push((
                            downstream.downstream_id,
                            Mining::SubmitSharesSuccess(success),
                        ).into());
                    }
                    Err(err) => {
                        let code = match err {
                            ShareValidationError::Invalid(code) => code,
                            ShareValidationError::Stale(code) => code,
                            ShareValidationError::InvalidJobId(code) => code,
                            ShareValidationError::DoesNotMeetTarget(code) => code,
                            ShareValidationError::DuplicateShare(code) => code,
                            ShareValidationError::VersionRollingNotAllowed(code) => code,
                            _ => unreachable!(),
                        };
                        error!("❌ SubmitSharesError: ch={}, seq={}, error={code}", channel_id, msg.sequence_number);
                        messages.push((downstream_id, build_error(code)).into());
                    }
                }

                if !is_downstream_share_valid {
                    return Ok(messages);
                }

                // Send share report to ehash-mint if configured
                if let Some(share_hash) = ehash_share_hash {
                    // Calculate difficulty ratio: network_difficulty / channel_difficulty
                    // Lower target = higher difficulty, so ratio = network_target / channel_target
                    let channel_target_bytes = standard_channel.get_target().to_le_bytes();
                    let network_target_bytes = prev_hash.target.inner_as_ref();
                    // Convert targets to f64 for ratio calculation using first 8 bytes
                    let difficulty_ratio = {
                        let channel_val = u64::from_le_bytes(channel_target_bytes[0..8].try_into().unwrap_or([0u8; 8]));
                        let network_val = u64::from_le_bytes(network_target_bytes[0..8].try_into().unwrap_or([1u8; 8]));
                        if channel_val == 0 {
                            0.001 // Fallback for regtest/edge cases
                        } else {
                            (network_val as f64) / (channel_val as f64)
                        }
                    };

                    // Look up pubkey for this channel
                    if let Some(pubkey) = channel_manager_data.ehash_pubkey_store.get(downstream_id, channel_id) {
                        // Pubkey is registered - send share report directly
                        let mut pubkey_bytes = [0u8; 33];
                        pubkey_bytes.copy_from_slice(pubkey.as_bytes());
                        let report = ShareReportData {
                            pubkey: pubkey_bytes,
                            share_hash,
                            difficulty_ratio,
                            block_found: ehash_block_found,
                        };
                        debug!(
                            downstream_id,
                            channel_id,
                            difficulty_ratio,
                            block_found = ehash_block_found,
                            "Sending share report to ehash-mint"
                        );
                        channel_manager_data.ehash_report_sender.try_send_share(report);
                    } else {
                        // Pubkey not yet registered - buffer the share
                        let key = (downstream_id, channel_id);
                        let pending = channel_manager_data.pending_ehash_shares
                            .entry(key)
                            .or_insert_with(|| PendingChannelShares::new(
                                channel_manager_data.ehash_pubkey_timeout_secs
                            ));
                        pending.push(PendingShareData {
                            share_hash,
                            difficulty_ratio,
                            block_found: ehash_block_found,
                        });
                        debug!(
                            downstream_id,
                            channel_id,
                            buffered_count = pending.shares.len(),
                            "Buffered share pending RegisterChannelPubkey"
                        );
                    }
                }

                if let Some(upstream_channel) = channel_manager_data.upstream_channel.as_mut() {
                    let key = (downstream_id, channel_id, downstream_job_id).into();

                    let template_id = channel_manager_data
                        .downstream_channel_id_and_job_id_to_template_id
                        .get(&key)
                        .copied();

                    let upstream_job_id = template_id
                        .and_then(|tid| channel_manager_data.template_id_to_upstream_job_id.get(&tid))
                        .copied();

                    let extranonce_prefix = standard_channel.get_extranonce_prefix();
                    let upstream_extranonce_prefix = upstream_channel.get_extranonce_prefix();
                    let extranonce = &extranonce_prefix[upstream_extranonce_prefix.len()..];

                    let mut upstream_message = SubmitSharesExtended {
                        channel_id: upstream_channel.get_channel_id(),
                        job_id: 0, // set later if known
                        extranonce: extranonce.to_vec().try_into().map_err(JDCError::shutdown)?,
                        nonce: msg.nonce,
                        ntime: msg.ntime,
                        // We assign sequence number later, when we validate the share
                        // and send it to upstream.
                        sequence_number: 0,
                        version: msg.version,
                    };

                    match upstream_job_id {
                        // The presence of an `upstream_job_id` indicates that the upstream
                        // has acknowledged the custom job (`SetCustomMiningJob.Success` was received by JDC) 
                        // and is ready to accept shares for it.
                        //
                        // We use optimistic mining: downstream miners are instructed to start
                        // mining before the upstream acknowledgement arrives. Once the custom job
                        // is acknowledged, shares can be safely submitted.
                        //
                        // See the Job Declaration Modes section for details:
                        // https://stratumprotocol.org/specification/06-job-declaration-protocol/#63-job-declaration-modes
                        Some(upstream_job_id) => {
                            upstream_message.job_id = upstream_job_id;
                            // In developer mode, skip upstream PoW validation
                            let res = if developer_mode {
                                Ok(client::share_accounting::ShareValidationResult::Valid(Hash::all_zeros()))
                            } else {
                                upstream_channel.validate_share(upstream_message.clone())
                            };
                            match res {
                                Ok(client::share_accounting::ShareValidationResult::Valid(share_hash)) => {
                                    upstream_message.sequence_number = channel_manager_data.sequence_number_factory.fetch_add(1, Ordering::Relaxed);
                                    info!(
                                        "SubmitSharesStandard, forwarding it to upstream: valid share | channel_id: {}, sequence_number: {}, share_hash: {}  ✅",
                                        channel_id, upstream_message.sequence_number, share_hash
                                    );
                                    messages.push(Mining::SubmitSharesExtended(upstream_message).into());
                                }
                                Ok(client::share_accounting::ShareValidationResult::BlockFound(share_hash)) => {
                                    upstream_message.sequence_number = channel_manager_data.sequence_number_factory.fetch_add(1, Ordering::Relaxed);
                                    info!("SubmitSharesStandard forwarding it to upstream: 💰 Block Found!!! 💰{share_hash}");
                                    let push_solution = PushSolution {
                                        extranonce: standard_channel.get_extranonce_prefix().to_vec().try_into().map_err(JDCError::shutdown)?,
                                        ntime: upstream_message.ntime,
                                        nonce: upstream_message.nonce,
                                        version: upstream_message.version,
                                        nbits: prev_hash.n_bits,
                                        prev_hash: prev_hash.prev_hash.clone(),
                                    };
                                    messages.push(JobDeclaration::PushSolution(push_solution).into());
                                    messages.push(Mining::SubmitSharesExtended(upstream_message).into());
                                }
                                Err(err) => {
                                    let code = match err {
                                        client::share_accounting::ShareValidationError::Invalid(code) => code,
                                        client::share_accounting::ShareValidationError::Stale(code) => code,
                                        client::share_accounting::ShareValidationError::InvalidJobId(code) => code,
                                        client::share_accounting::ShareValidationError::DoesNotMeetTarget(code) => code,
                                        client::share_accounting::ShareValidationError::DuplicateShare(code) => code,
                                        client::share_accounting::ShareValidationError::VersionRollingNotAllowed(code) => code,
                                        _ => unreachable!(),
                                    };
                                    debug!("❌ SubmitSharesError not forwarding it to upstream: ch={}, seq={}, error={code}", channel_id, upstream_message.sequence_number);
                                }
                            }
                        }
                        None => {
                            debug!(
                                "SubmitSharesStandard: upstream job_id not yet known (still waiting for the SetCustomMiningJob.Success message), caching share (channel_id={}, downstream_job_id={})",
                                channel_id, downstream_job_id
                            );
                            if let Some(template_id) = template_id {
                                let hash = downstream_share_hash
                                    .expect("downstream_share_hash must be set when downstream share is valid");
                                let entry = SharesOrderedByDiff::new(upstream_message.into_static(), hash);
                                let heap = channel_manager_data
                                    .cached_shares
                                    .entry(template_id)
                                    .or_default();
                                add_share_to_cache(heap, entry);
                            } else {
                                warn!(
                                    "SubmitSharesStandard: could not cache share, no template_id found for key (downstream_id={}, channel_id={}, downstream_job_id={})",
                                    downstream_id, channel_id, downstream_job_id
                                );
                            }
                        }
                    }
                }

                Ok(messages)
            })
        })?;

        for message in messages {
            // A send can only fail if the receiver side of the channel is closed.
            // Since this is an unbounded channel, it cannot fail due to capacity
            // limits (which would only apply to bounded channels).
            if let Err(e) = message.forward(&self.channel_manager_io).await {
                tracing::error!("Failed to forward message {e:?}");
            }
        }

        Ok(())
    }

    // Handles a `SubmitSharesExtended` message from a downstream.
    //
    // Steps:
    // 1. Validate the share against the downstream channel.
    //    - On error, respond with `SubmitSharesError`.
    //    - On success, acknowledge with `SubmitSharesSuccess` (and optionally a block found).
    //
    // 2. If the share is valid, attempt to forward it upstream:
    //    - Translate the share into an upstream `SubmitSharesExtended`.
    //    - Validate with the upstream channel.
    //    - Forward valid shares (or block solutions) upstream.
    async fn handle_submit_shares_extended(
        &mut self,
        client_id: Option<usize>,
        msg: SubmitSharesExtended<'_>,
        tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        info!("Received SubmitSharesExtended");
        let channel_id = msg.channel_id;
        let downstream_job_id = msg.job_id;
        let downstream_id =
            client_id.expect("client_id must be present for downstream_id extraction");
        let negotiated_extensions = self.get_negotiated_extensions_with_client(client_id);

        // Capture developer_mode before entering the closure
        let developer_mode = self.is_developer_mode();
        if developer_mode {
            self.log_developer_mode_warning();
            debug!("Developer mode: skipping PoW validation for extended share");
        }

        let build_error = |code: &str| {
            Mining::SubmitSharesError(SubmitSharesError {
                channel_id,
                sequence_number: msg.sequence_number,
                error_code: code.to_string().try_into().expect("valid error code"),
            })
        };

        let messages = self.channel_manager_data.super_safe_lock(|channel_manager_data| {
            let Some(downstream) = channel_manager_data.downstream.get_mut(&downstream_id) else {
                warn!("No downstream found for downstream_id={downstream_id}");
                return Err(JDCError::disconnect(JDCErrorKind::DownstreamNotFound(downstream_id), downstream_id));
            };
            let Some(prev_hash) = channel_manager_data.last_new_prev_hash.as_ref() else {
                warn!("No prev_hash available yet, ignoring share");
                return Err(JDCError::disconnect(JDCErrorKind::LastNewPrevhashNotFound, downstream_id));
            };
            downstream.downstream_data.super_safe_lock(|data| {
                let mut messages: Vec<RouteMessageTo> = vec![];

                let Some(extended_channel) = data.extended_channels.get_mut(&channel_id) else {
                    error!(
                        "SubmitSharesError: channel_id: {channel_id}, sequence_number: {}, error_code: {}",
                        msg.sequence_number, ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID
                    );
                    return Ok(vec![(
                        downstream_id,
                        build_error(ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID),
                    )
                        .into()]);
                };
                // here we extract and set the user_identity from the TLV fields if the extension is negotiated
                let user_identity = if negotiated_extensions.as_ref().is_ok_and(|exts| exts.contains(&EXTENSION_TYPE_WORKER_HASHRATE_TRACKING)) {
                    tlv_fields.and_then(|tlvs| {
                        tlvs.iter()
                            .find(|tlv| {
                                tlv.r#type.extension_type == EXTENSION_TYPE_WORKER_HASHRATE_TRACKING
                                    && tlv.r#type.field_type == TLV_FIELD_TYPE_USER_IDENTITY
                            })
                            .and_then(|tlv| UserIdentity::from_tlv(tlv).ok())
                    })
                } else {
                    None
                };
                if let Some(_user_identity) = user_identity {
                    // here we have the UserIdentity TLV, so we can use it to enhance monitoring of individual miners in the future
                }

                let Some(vardiff) = channel_manager_data.vardiff.get_mut(&(downstream_id, channel_id).into()) else {
                    return Ok(vec![(downstream_id, Mining::CloseChannel(create_close_channel_msg(channel_id, "invalid-channel-id"))).into()]);
                };
                vardiff.increment_shares_since_last_update();

                // In developer mode, skip PoW validation and treat share as valid
                // Generate a unique hash from share data to avoid duplicate detection
                let res = if developer_mode {
                    use stratum_apps::stratum_core::bitcoin::hashes::sha256d;
                    // Create unique hash from: downstream_id + channel_id + sequence + nonce + ntime
                    let mut data = Vec::with_capacity(24);
                    data.extend_from_slice(&(downstream_id as u64).to_le_bytes());
                    data.extend_from_slice(&channel_id.to_le_bytes());
                    data.extend_from_slice(&msg.sequence_number.to_le_bytes());
                    data.extend_from_slice(&msg.nonce.to_le_bytes());
                    data.extend_from_slice(&msg.ntime.to_le_bytes());
                    let dev_hash = sha256d::Hash::hash(&data);
                    Ok(ShareValidationResult::Valid(dev_hash.into()))
                } else {
                    extended_channel.validate_share(msg.clone())
                };
                let mut is_downstream_share_valid = false;
                let mut downstream_share_hash: Option<sha256d::Hash> = None;
                let mut ehash_share_hash: Option<[u8; 32]> = None;
                let mut ehash_block_found = false;
                match res {
                    Ok(ShareValidationResult::Valid(share_hash)) => {
                        let share_accounting = extended_channel.get_share_accounting();
                        if share_accounting.should_acknowledge() {
                            let success = SubmitSharesSuccess {
                                channel_id,
                                last_sequence_number: share_accounting.get_last_share_sequence_number(),
                                new_submits_accepted_count: share_accounting.get_last_batch_accepted(),
                                new_shares_sum: share_accounting.get_last_batch_work_sum(),
                            };
                            info!("SubmitSharesExtended on downstream channel: {} ✅", success);
                            messages.push((downstream.downstream_id, Mining::SubmitSharesSuccess(success)).into());
                        } else {
                            info!(
                                "SubmitSharesExtended on downstream channel: valid share | channel_id: {}, sequence_number: {}, share_hash: {} ☑️",
                                channel_id, msg.sequence_number, share_hash
                            );
                        }
                        downstream_share_hash = Some(share_hash);
                        is_downstream_share_valid = true;
                        ehash_share_hash = Some(share_hash.to_byte_array());
                    }
                    Ok(ShareValidationResult::BlockFound(share_hash, template_id, coinbase)) => {
                        info!("SubmitSharesExtended on downstream channel: 💰 Block Found!!! 💰{share_hash}");
                        downstream_share_hash = Some(share_hash);
                        if let Some(template_id) = template_id {
                            info!("SubmitSharesExtended: Propagating solution to the Template Provider.");
                            let solution = SubmitSolution {
                                template_id,
                                version: msg.version,
                                header_timestamp: msg.ntime,
                                header_nonce: msg.nonce,
                                coinbase_tx: coinbase.try_into().map_err(JDCError::shutdown)?,
                            };
                            messages.push(TemplateDistribution::SubmitSolution(solution.clone()).into());
                        }
                        let share_accounting = extended_channel.get_share_accounting().clone();
                        let success = SubmitSharesSuccess {
                            channel_id,
                            last_sequence_number: share_accounting.get_last_share_sequence_number(),
                            new_submits_accepted_count: share_accounting.get_last_batch_accepted(),
                            new_shares_sum: share_accounting.get_last_batch_work_sum(),
                        };
                        is_downstream_share_valid = true;
                        ehash_share_hash = Some(share_hash.to_byte_array());
                        // Only report block found if we're solo mining (we get the coinbase)
                        ehash_block_found = get_jd_mode() == JdMode::SoloMining;
                        messages.push((
                            downstream.downstream_id,
                            Mining::SubmitSharesSuccess(success),
                        ).into());
                    }
                    Err(err) => {
                        let code = match err {
                            ShareValidationError::Invalid(code) => code,
                            ShareValidationError::Stale(code) => code,
                            ShareValidationError::InvalidJobId(code) => code,
                            ShareValidationError::DoesNotMeetTarget(code) => code,
                            ShareValidationError::DuplicateShare(code) => code,
                            ShareValidationError::BadExtranonceSize(code) => code,
                            ShareValidationError::VersionRollingNotAllowed(code) => code,
                            _ => unreachable!(),
                        };
                        error!("❌ SubmitSharesError on downstream channel: ch={}, seq={}, error={code}", channel_id, msg.sequence_number);
                        messages.push((downstream_id, build_error(code)).into());
                    }
                }

                if !is_downstream_share_valid{
                    return Ok(messages);
                }

                // Send share report to ehash-mint if configured
                if let Some(share_hash) = ehash_share_hash {
                    // Calculate difficulty ratio: network_difficulty / channel_difficulty
                    // Lower target = higher difficulty, so ratio = network_target / channel_target
                    let channel_target_bytes = extended_channel.get_target().to_le_bytes();
                    let network_target_bytes = prev_hash.target.inner_as_ref();
                    // Convert targets to f64 for ratio calculation using first 8 bytes
                    let difficulty_ratio = {
                        let channel_val = u64::from_le_bytes(channel_target_bytes[0..8].try_into().unwrap_or([0u8; 8]));
                        let network_val = u64::from_le_bytes(network_target_bytes[0..8].try_into().unwrap_or([1u8; 8]));
                        if channel_val == 0 {
                            0.001 // Fallback for regtest/edge cases
                        } else {
                            (network_val as f64) / (channel_val as f64)
                        }
                    };

                    // Look up pubkey for this channel
                    if let Some(pubkey) = channel_manager_data.ehash_pubkey_store.get(downstream_id, channel_id) {
                        // Pubkey is registered - send share report directly
                        let mut pubkey_bytes = [0u8; 33];
                        pubkey_bytes.copy_from_slice(pubkey.as_bytes());
                        let report = ShareReportData {
                            pubkey: pubkey_bytes,
                            share_hash,
                            difficulty_ratio,
                            block_found: ehash_block_found,
                        };
                        debug!(
                            downstream_id,
                            channel_id,
                            difficulty_ratio,
                            block_found = ehash_block_found,
                            "Sending share report to ehash-mint"
                        );
                        channel_manager_data.ehash_report_sender.try_send_share(report);
                    } else {
                        // Pubkey not yet registered - buffer the share
                        let key = (downstream_id, channel_id);
                        let pending = channel_manager_data.pending_ehash_shares
                            .entry(key)
                            .or_insert_with(|| PendingChannelShares::new(
                                channel_manager_data.ehash_pubkey_timeout_secs
                            ));
                        pending.push(PendingShareData {
                            share_hash,
                            difficulty_ratio,
                            block_found: ehash_block_found,
                        });
                        debug!(
                            downstream_id,
                            channel_id,
                            buffered_count = pending.shares.len(),
                            "Buffered share pending RegisterChannelPubkey"
                        );
                    }
                }

                if let Some(upstream_channel) = channel_manager_data.upstream_channel.as_mut() {
                    let key = (downstream_id, channel_id, downstream_job_id).into();

                    let template_id = channel_manager_data
                        .downstream_channel_id_and_job_id_to_template_id
                        .get(&key)
                        .copied();

                    let upstream_job_id = template_id
                        .and_then(|tid| channel_manager_data.template_id_to_upstream_job_id.get(&tid))
                        .copied();

                    let extranonce_prefix = extended_channel.get_extranonce_prefix();
                    let upstream_extranonce_prefix = upstream_channel.get_extranonce_prefix();
                    let new_extranonce_prefix = &extranonce_prefix[upstream_extranonce_prefix.len()..];

                    let mut upstream_message = msg.clone();
                    upstream_message.channel_id = upstream_channel.get_channel_id();
                    // We assign sequence number later, when we validate the share
                    // and send it to upstream.
                    upstream_message.sequence_number = 0;

                    let mut extranonce = vec![];
                    extranonce.extend_from_slice(new_extranonce_prefix);
                    extranonce.extend_from_slice(&msg.extranonce.to_vec());
                    upstream_message.extranonce = extranonce.try_into().map_err(|e| JDCError::disconnect(e, downstream_id))?;

                    match upstream_job_id {
                    // The presence of an `upstream_job_id` indicates that the upstream
                    // has acknowledged the custom job (`SetCustomMiningJob.Success` was received by JDC) 
                    // and is ready to accept shares for it.
                    //
                    // We use optimistic mining: downstream miners are instructed to start
                    // mining before the upstream acknowledgement arrives. Once the custom job
                    // is acknowledged, shares can be safely submitted.
                    //
                    // See the Job Declaration Modes section for details:
                    // https://stratumprotocol.org/specification/06-job-declaration-protocol/#63-job-declaration-modes
                        Some(upstream_job_id) => {
                            upstream_message.job_id = upstream_job_id;
                            // In developer mode, skip upstream PoW validation
                            let res = if developer_mode {
                                Ok(client::share_accounting::ShareValidationResult::Valid(Hash::all_zeros()))
                            } else {
                                upstream_channel.validate_share(upstream_message.clone())
                            };
                            match res {
                                Ok(client::share_accounting::ShareValidationResult::Valid(share_hash)) => {
                                    upstream_message.sequence_number = channel_manager_data.sequence_number_factory.fetch_add(1, Ordering::Relaxed);
                                    info!(
                                        "SubmitSharesExtended forwarding it to upstream: valid share | channel_id: {}, sequence_number: {}, share_hash: {}  ✅",
                                        channel_id, upstream_message.sequence_number, share_hash
                                    );
                                    messages.push(
                                        Mining::SubmitSharesExtended(upstream_message.into_static()).into(),
                                    );
                                }
                                Ok(client::share_accounting::ShareValidationResult::BlockFound(share_hash)) => {
                                    upstream_message.sequence_number = channel_manager_data.sequence_number_factory.fetch_add(1, Ordering::Relaxed);
                                    info!("SubmitSharesExtended forwarding it to upstream: 💰 Block Found!!! 💰{share_hash}");
                                    let mut channel_extranonce = upstream_channel.get_extranonce_prefix().to_vec();
                                    channel_extranonce.extend_from_slice(&upstream_message.extranonce.to_vec());
                                    let push_solution = PushSolution {
                                        extranonce: channel_extranonce.try_into().map_err(JDCError::shutdown)?,
                                        ntime: upstream_message.ntime,
                                        nonce: upstream_message.nonce,
                                        version: upstream_message.version,
                                        nbits: prev_hash.n_bits,
                                        prev_hash: prev_hash.prev_hash.clone(),
                                    };
                                    messages.push(JobDeclaration::PushSolution(push_solution.clone()).into());
                                    // TODO here we should add the user_identity TLV to the SubmitSharesExtended
                                    // frame in case the extension n.2 has been negotiated between JDC and Pool.
                                    messages.push(
                                        Mining::SubmitSharesExtended(upstream_message.into_static()).into(),
                                    );
                                }
                                Err(err) => {
                                    let code = match err {
                                        client::share_accounting::ShareValidationError::Invalid(code)=>code,
                                        client::share_accounting::ShareValidationError::Stale(code)=>code,
                                        client::share_accounting::ShareValidationError::InvalidJobId(code)=>code,
                                        client::share_accounting::ShareValidationError::DoesNotMeetTarget(code)=>code,
                                        client::share_accounting::ShareValidationError::DuplicateShare(code)=>code,
                                        client::share_accounting::ShareValidationError::BadExtranonceSize(code)=>code,
                                        client::share_accounting::ShareValidationError::VersionRollingNotAllowed(code)=>code,
                                    _ => unreachable!(),
                                    };
                                    debug!("❌ SubmitSharesError not forwarding it to upstream: ch={}, seq={}, error={code}", channel_id, upstream_message.sequence_number);
                                }
                            }
                        }
                        None =>{
                            debug!("Upstream job_id not yet known (still waiting for the SetCustomMiningJob.Success message), caching share");

                            if let Some(template_id) = template_id {
                                let hash = downstream_share_hash
                                    .expect("downstream_share_hash must be set when downstream share is valid");
                                let entry = SharesOrderedByDiff::new(upstream_message.into_static(), hash);
                                let heap = channel_manager_data
                                    .cached_shares
                                    .entry(template_id)
                                    .or_default();
                                add_share_to_cache(heap, entry);
                            } else {
                                warn!(
                                  "SubmitSharesExtended: could not cache share, no template_id found for key (downstream_id={}, channel_id={}, downstream_job_id={})",
                                  downstream_id, channel_id, downstream_job_id
                              );
                            }

                        }
                    }
                }

                Ok(messages)
            })
        })?;

        for message in messages {
            // A send can only fail if the receiver side of the channel is closed.
            // Since this is an unbounded channel, it cannot fail due to capacity
            // limits (which would only apply to bounded channels).
            if let Err(e) = message.forward(&self.channel_manager_io).await {
                tracing::error!("Failed to forward message {e:?}");
            }
        }

        Ok(())
    }

    // Handles an incoming `SetCustomMiningJob` message from a downstream.
    async fn handle_set_custom_mining_job(
        &mut self,
        _client_id: Option<usize>,
        msg: SetCustomMiningJob<'_>,
        _tlv_fields: Option<&[Tlv]>,
    ) -> Result<(), Self::Error> {
        warn!("Received: {}", msg);
        Err(JDCError::log(JDCErrorKind::UnexpectedMessage(
            0,
            MESSAGE_TYPE_SET_CUSTOM_MINING_JOB,
        )))
    }
}

/// PoolMining-mode helpers for `ChannelManager`.
impl ChannelManager {
    /// Handles `OpenExtendedMiningChannel` when operating in PoolMining mode.
    ///
    /// Instead of building jobs from templates (as in SoloMining/JobDeclaration modes),
    /// this uses the cached `last_pool_job` and `last_pool_prev_hash` received from the
    /// upstream pool. If no pool job is available yet, the request is queued in
    /// `pending_downstream_requests` for later processing when the pool sends its first job.
    async fn handle_open_extended_mining_channel_pool_mining(
        &mut self,
        downstream_id: usize,
        request_id: u32,
        user_identity: &str,
        msg: &OpenExtendedMiningChannel<'_>,
    ) -> Result<(), <Self as HandleMiningMessagesFromClientAsync>::Error> {
        let nominal_hash_rate = msg.nominal_hash_rate;
        let requested_max_target =
            Target::from_le_bytes(msg.max_target.inner_as_ref().try_into().unwrap());
        let requested_min_rollable_extranonce_size = msg.min_extranonce_size;

        let build_error = |code: &str| {
            Mining::OpenMiningChannelError(OpenMiningChannelError {
                request_id,
                error_code: code.to_string().try_into().expect("valid error code"),
            })
        };

        let messages: Vec<RouteMessageTo> = self
            .channel_manager_data
            .super_safe_lock(|channel_manager_data| {
                // Check if we have a cached pool job and prevhash
                let last_pool_job = match channel_manager_data.last_pool_job.clone() {
                    Some(job) => job,
                    None => {
                        // No pool job yet - queue the request for later
                        info!(
                            downstream_id,
                            "PoolMining: no pool job yet, queueing open channel request"
                        );
                        channel_manager_data
                            .pending_downstream_requests
                            .push_back((downstream_id, msg.clone().into_static()).into());
                        return Ok(vec![]);
                    }
                };

                let last_pool_prev_hash = match channel_manager_data.last_pool_prev_hash.clone() {
                    Some(ph) => ph,
                    None => {
                        // No pool prevhash yet - queue the request for later
                        info!(
                            downstream_id,
                            "PoolMining: no pool prevhash yet, queueing open channel request"
                        );
                        channel_manager_data
                            .pending_downstream_requests
                            .push_back((downstream_id, msg.clone().into_static()).into());
                        return Ok(vec![]);
                    }
                };

                let Some(downstream) = channel_manager_data.downstream.get_mut(&downstream_id)
                else {
                    error!(downstream_id, "Downstream not found");
                    return Err(JDCError::disconnect(
                        JDCErrorKind::DownstreamNotFound(downstream_id),
                        downstream_id,
                    ));
                };

                downstream.downstream_data.super_safe_lock(|data| {
                    let mut messages: Vec<RouteMessageTo> = vec![];
                    let extended_channel_id =
                        data.channel_id_factory.fetch_add(1, Ordering::Relaxed);

                    let extranonce_prefix = match channel_manager_data
                        .extranonce_allocator
                        .allocate_extended(requested_min_rollable_extranonce_size.into())
                    {
                        Ok(p) => p,
                        Err(e) => {
                            error!(?e, "Extranonce prefix error");
                            return Ok(vec![(
                                downstream_id,
                                build_error("min-extranonce-size-too-large"),
                            )
                                .into()]);
                        }
                    };

                    let job_store = DefaultJobStore::new();

                    let full_extranonce_size = channel_manager_data
                        .upstream_channel
                        .as_ref()
                        .map(|channel| channel.get_full_extranonce_size())
                        .unwrap_or(SOLO_FULL_EXTRANONCE_SIZE as usize);

                    // Ensure the group channel knows the correct full_extranonce_size
                    // (may not have been set if downstream connects after upstream channel opened)
                    data.group_channel.set_full_extranonce_size(full_extranonce_size);

                    let rollable_extranonce_size =
                        full_extranonce_size - extranonce_prefix.len();

                    let mut extended_channel =
                        match ExtendedChannel::new_for_job_declaration_client(
                            extended_channel_id,
                            user_identity.to_string(),
                            extranonce_prefix,
                            requested_max_target,
                            nominal_hash_rate,
                            true,
                            rollable_extranonce_size as u16,
                            self.share_batch_size,
                            self.shares_per_minute,
                            job_store,
                            channel_manager_data.pool_tag_string.clone(),
                            self.miner_tag_string.clone(),
                        ) {
                            Ok(c) => c,
                            Err(e) => {
                                error!(?e, "Failed to create ExtendedChannel");
                                return match e {
                                    ExtendedChannelError::OpenChannelInvalidNominalHashrate(_) => Ok(vec![(
                                        downstream_id,
                                        build_error("invalid-nominal-hashrate"),
                                    )
                                        .into()]),
                                    other => Err(JDCError::disconnect(other, downstream_id)),
                                };
                            }
                        };

                    let group_channel_id = data.group_channel.get_group_channel_id();

                    // 1. Send OpenExtendedMiningChannelSuccess
                    let open_extended_mining_channel_success =
                        OpenExtendedMiningChannelSuccess {
                            request_id,
                            channel_id: extended_channel_id,
                            target: extended_channel.get_target().to_le_bytes().into(),
                            extranonce_prefix: extended_channel
                                .get_extranonce_prefix()
                                .to_vec()
                                .try_into()
                                .expect("valid extranonce prefix"),
                            extranonce_size: extended_channel.get_rollable_extranonce_size(),
                            group_channel_id,
                        }
                        .into_static();

                    let full_extranonce_size = extended_channel.get_full_extranonce_size();

                    messages.push(
                        (
                            downstream_id,
                            Mining::OpenExtendedMiningChannelSuccess(
                                open_extended_mining_channel_success,
                            ),
                        )
                            .into(),
                    );

                    // 2. Register the pool job with the channel so validate_share can find it
                    let pool_job_id = last_pool_job.job_id;
                    let mut forwarded_job = last_pool_job;
                    forwarded_job.channel_id = extended_channel_id;

                    // Register the pool job for share validation
                    extended_channel.on_pool_job(forwarded_job.clone());

                    // Set chain_tip and activate the job
                    let prev_hash_for_channel = SetNewPrevHash {
                        channel_id: extended_channel_id,
                        job_id: pool_job_id,
                        prev_hash: last_pool_prev_hash.prev_hash.clone(),
                        min_ntime: last_pool_prev_hash.min_ntime,
                        nbits: last_pool_prev_hash.nbits,
                    };
                    extended_channel.on_pool_prev_hash(prev_hash_for_channel);

                    messages.push(
                        (
                            downstream_id,
                            Mining::NewExtendedMiningJob(forwarded_job),
                        )
                            .into(),
                    );

                    // 3. Send last_pool_prev_hash as SetNewPrevHash (with adjusted channel_id)
                    let set_new_prev_hash_mining = SetNewPrevHash {
                        channel_id: extended_channel_id,
                        job_id: pool_job_id,
                        prev_hash: last_pool_prev_hash.prev_hash.clone(),
                        min_ntime: last_pool_prev_hash.min_ntime,
                        nbits: last_pool_prev_hash.nbits,
                    };
                    messages.push(
                        (
                            downstream_id,
                            Mining::SetNewPrevHash(set_new_prev_hash_mining),
                        )
                            .into(),
                    );

                    // 4. Register the channel and update mappings
                    let vardiff = VardiffState::new().expect("Vardiff should instantiate.");
                    data.extended_channels
                        .insert(extended_channel_id, extended_channel);

                    // Use pool job_id as synthetic template_id (consistent with upstream handler)
                    let synthetic_template_id = pool_job_id as u64;
                    channel_manager_data
                        .downstream_channel_id_and_job_id_to_template_id
                        .insert(
                            (downstream_id, extended_channel_id, pool_job_id).into(),
                            synthetic_template_id,
                        );
                    channel_manager_data
                        .vardiff
                        .insert((downstream_id, extended_channel_id).into(), vardiff);

                    data.group_channel
                        .add_channel_id(extended_channel_id, full_extranonce_size)
                        .map_err(|e| {
                            error!("Failed to add channel id to group channel: {:?}", e);
                            JDCError::shutdown(e)
                        })?;

                    Ok(messages)
                })
            })?;

        debug!(
            count = messages.len(),
            "handle_open_extended_mining_channel_pool_mining: forwarding messages"
        );
        for message in messages {
            let _ = message.forward(&self.channel_manager_io).await;
        }
        debug!("handle_open_extended_mining_channel_pool_mining: done forwarding");

        Ok(())
    }
}

/// Computes how many bytes of extranonce the pool's coinbase template can accommodate.
///
/// Parses the coinbase_tx_prefix to find the scriptsig length varint and how many
/// scriptsig bytes are already present in the prefix. The remaining space is what
/// the extranonce must fit into.
fn coinbase_extranonce_capacity(coinbase_tx_prefix: &[u8]) -> usize {
    if coinbase_tx_prefix.len() < 42 {
        return 0;
    }
    // version(4) + txin_count(1, assume compact) + prev_hash(32) + prev_index(4) = 41
    let offset = 41;
    let (scriptsig_len, varint_size) = {
        let first = coinbase_tx_prefix[offset];
        if first < 0xfd {
            (first as usize, 1usize)
        } else if first == 0xfd && coinbase_tx_prefix.len() > offset + 2 {
            let val = u16::from_le_bytes([
                coinbase_tx_prefix[offset + 1],
                coinbase_tx_prefix[offset + 2],
            ]);
            (val as usize, 3usize)
        } else {
            return 0;
        }
    };
    let scriptsig_start = offset + varint_size;
    let scriptsig_bytes_in_prefix = coinbase_tx_prefix.len().saturating_sub(scriptsig_start);
    scriptsig_len.saturating_sub(scriptsig_bytes_in_prefix)
}
