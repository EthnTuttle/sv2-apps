//! A Noise-encrypted wrapper over any `AsyncRead + AsyncWrite` stream.
//!
//! Sibling of [`super::noise_stream`] which is concretely typed on
//! [`tokio::net::TcpStream`]. This file exists so the iroh transport (which
//! produces [`iroh::endpoint::SendStream`] + [`iroh::endpoint::RecvStream`]
//! that implement [`tokio::io::AsyncWrite`] / [`tokio::io::AsyncRead`]) can
//! reuse the same Noise handshake state machine without forcing a generic
//! refactor of the existing TCP-based implementation.
//!
//! Yes, this duplicates the Noise pump logic from `noise_stream.rs`. The
//! duplication is intentional and load-bearing for rebase-friendliness: the
//! TCP path keeps using `NoiseTcpStream` verbatim so upstream commits to that
//! file never conflict with this branch. If upstream itself ever generalizes
//! `noise_stream.rs`, this file can simply be deleted.

use std::time::Duration;

use crate::network_helpers::Error;
use stratum_core::{
    codec_sv2::{
        Decoded, Decrypted, EncodableFrame, Handshake, HandshakeMessage, NoiseDecoder,
        NoiseEncoder, SerializedFrame, Transport, TransportDecryptState, TransportEncryptState,
        state::{ExpectsHandshakeMessage, InitiatorSent},
    },
    noise_sv2::{
        AeadError, ELLSWIFT_ENCODING_SIZE, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE, Initiator,
        Responder,
    },
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tracing::debug;

/// Which side of the Noise NX handshake a [`NoiseGenericStream`] plays.
pub enum HandshakeRole {
    /// The dialing side, which verifies the responder's certificate.
    Initiator(Box<Initiator>),
    /// The accepting side, which presents a certificate signed by its authority key.
    Responder(Box<Responder>),
}

/// A Noise-secured duplex stream that wraps any `AsyncRead + AsyncWrite + Unpin + Send`
/// transport and provides secure read/write capabilities using the Noise protocol.
///
/// This stream performs the full Noise handshake during construction and returns
/// a bidirectional encrypted stream split into read and write halves.
///
/// **Note:** This struct is **not cancellation-safe**. If `read_frame()` or
/// `write_frame()` is canceled mid-way, internal state may be left in an
/// inconsistent state, which can lead to protocol errors or dropped frames.
pub struct NoiseGenericStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    reader: NoiseGenericReadHalf<S>,
    writer: NoiseGenericWriteHalf<S>,
}

/// The reading half of a [`NoiseGenericStream`].
pub struct NoiseGenericReadHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    reader: ReadHalf<S>,
    decoder: NoiseDecoder,
    state: Option<TransportDecryptState>,
    current_frame_buf: Vec<u8>,
    bytes_read: usize,
}

/// The writing half of a [`NoiseGenericStream`].
pub struct NoiseGenericWriteHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    writer: WriteHalf<S>,
    encoder: NoiseEncoder,
    state: TransportEncryptState,
}

impl<S> NoiseGenericStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Constructs a new `NoiseGenericStream` over the given transport,
    /// performing the Noise handshake in the given `role`.
    ///
    /// `timeout` applies to each individual handshake read.
    pub async fn new(stream: S, role: HandshakeRole, timeout: Duration) -> Result<Self, Error> {
        match role {
            HandshakeRole::Initiator(initiator) => Self::connect(stream, initiator, timeout).await,
            HandshakeRole::Responder(responder) => Self::accept(stream, responder, timeout).await,
        }
    }

    /// Runs the handshake as the Noise initiator over `stream`.
    pub async fn connect(
        stream: S,
        initiator: Box<Initiator>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut decoder = NoiseDecoder::new();
        let mut encoder = NoiseEncoder::new();
        let handshake = Handshake::initiator(initiator);

        let (first_msg, handshake) = handshake.step_0()?;
        send_handshake_frame(&mut writer, first_msg, &mut encoder).await?;
        debug!("First handshake message sent");

        let second_msg =
            receive_handshake_frame::<_, InitiatorSent>(&mut reader, &mut decoder, timeout).await?;
        debug!("Second handshake message received");
        let payload: [u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE] = second_msg
            .payload()
            .try_into()
            .map_err(|_| Error::HandshakeRemoteInvalidMessage)?;

        Ok(Self::from_transport(
            reader,
            writer,
            decoder,
            encoder,
            handshake.step_2(payload)?,
        ))
    }

    /// Runs the handshake as the Noise responder over `stream`.
    pub async fn accept(
        stream: S,
        responder: Box<Responder>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut decoder = NoiseDecoder::new();
        let mut encoder = NoiseEncoder::new();
        let handshake = Handshake::responder(responder);

        let first_msg =
            receive_handshake_frame::<_, Responder>(&mut reader, &mut decoder, timeout).await?;
        debug!("First handshake message received");
        let payload: [u8; ELLSWIFT_ENCODING_SIZE] = first_msg
            .payload()
            .try_into()
            .map_err(|_| Error::HandshakeRemoteInvalidMessage)?;

        let (second_msg, transport) = handshake.step_1(payload)?;
        send_handshake_frame(&mut writer, second_msg, &mut encoder).await?;
        debug!("Second handshake message sent");

        Ok(Self::from_transport(
            reader, writer, decoder, encoder, transport,
        ))
    }

    fn from_transport(
        reader: ReadHalf<S>,
        writer: WriteHalf<S>,
        decoder: NoiseDecoder,
        encoder: NoiseEncoder,
        transport: Transport,
    ) -> Self {
        let (encrypt_state, decrypt_state) = transport.split();

        Self {
            reader: NoiseGenericReadHalf {
                reader,
                decoder,
                state: Some(decrypt_state),
                current_frame_buf: vec![],
                bytes_read: 0,
            },
            writer: NoiseGenericWriteHalf {
                writer,
                encoder,
                state: encrypt_state,
            },
        }
    }

    /// Consumes the stream and returns its reader and writer halves.
    pub fn into_split(self) -> (NoiseGenericReadHalf<S>, NoiseGenericWriteHalf<S>) {
        (self.reader, self.writer)
    }
}

impl<S> NoiseGenericWriteHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Encrypts and writes a full frame to the transport.
    ///
    /// Not cancellation-safe.
    pub async fn write_frame<F: EncodableFrame>(&mut self, frame: F) -> Result<(), Error> {
        let buf = self.encoder.encode_transport(frame, &mut self.state)?;
        self.writer
            .write_all(buf.as_ref())
            .await
            .map_err(|_| Error::SocketClosed)?;
        Ok(())
    }

    /// Gracefully shuts down the writing half of the stream.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.writer
            .shutdown()
            .await
            .map_err(|_| Error::SocketClosed)
    }
}

impl<S> NoiseGenericReadHalf<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Reads and decodes a complete frame from the transport.
    ///
    /// Not cancellation-safe.
    pub async fn read_frame(&mut self) -> Result<SerializedFrame, Error> {
        loop {
            let expected = self.decoder.writable_len();

            if self.current_frame_buf.len() != expected {
                self.current_frame_buf.resize(expected, 0);
                self.bytes_read = 0;
            }

            while self.bytes_read < expected {
                let n = self
                    .reader
                    .read(&mut self.current_frame_buf[self.bytes_read..])
                    .await
                    .map_err(|_| Error::SocketClosed)?;

                if n == 0 {
                    return Err(Error::SocketClosed);
                }

                self.bytes_read += n;
            }

            self.decoder
                .writable()
                .copy_from_slice(&self.current_frame_buf[..]);

            self.bytes_read = 0;

            let state = self
                .state
                .take()
                .ok_or(stratum_core::codec_sv2::Error::AeadError(AeadError))?;
            match self.decoder.next_transport_frame(state)? {
                Decrypted::Frame(frame, state) => {
                    self.state = Some(state);
                    return Ok(frame);
                }
                Decrypted::Incomplete(_, state) => {
                    self.state = Some(state);
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

async fn send_handshake_frame<W>(
    writer: &mut W,
    frame: HandshakeMessage,
    encoder: &mut NoiseEncoder,
) -> Result<(), Error>
where
    W: AsyncWrite + Unpin + Send,
{
    let buffer = encoder.encode_handshake(frame);
    writer
        .write_all(buffer.as_ref())
        .await
        .map_err(|_| Error::SocketClosed)?;
    Ok(())
}

async fn receive_handshake_frame<R, E>(
    reader: &mut R,
    decoder: &mut NoiseDecoder,
    timeout: Duration,
) -> Result<HandshakeMessage, Error>
where
    R: AsyncRead + Unpin + Send,
    E: ExpectsHandshakeMessage,
{
    loop {
        let mut buffer = vec![0u8; decoder.writable_len()];
        tokio::time::timeout(timeout, reader.read_exact(&mut buffer))
            .await
            .map_err(|_| Error::HandshakeTimeout)?
            .map_err(|_| Error::SocketClosed)?;
        decoder.writable().copy_from_slice(&buffer);

        match decoder.next_handshake_frame::<E>() {
            Ok(Decoded::Frame(frame)) => return Ok(frame),
            Ok(Decoded::Incomplete(_)) => {
                debug!("Waiting for more bytes during handshake");
            }
            Err(e) => return Err(Error::CodecError(e)),
        }
    }
}

/// Fixtures shared by the transport tests in this crate.
#[cfg(test)]
pub(crate) mod test_fixtures {
    use crate::utils::types::OutboundFrame;
    use stratum_core::{
        codec_sv2::SerializedFrame,
        common_messages_sv2::{Protocol, SetupConnectionOwned},
        parsers_sv2::{AnyMessageOwned, CommonMessagesOwned},
    };

    /// Builds a `SetupConnection` frame, returning both the frame to hand to a
    /// writer and the SV2-serialized payload bytes the reading side must see
    /// after Noise decryption.
    pub(crate) fn setup_connection_frame() -> (OutboundFrame, Vec<u8>) {
        let setup = SetupConnectionOwned {
            protocol: Protocol::MiningProtocol,
            min_version: 2,
            max_version: 2,
            flags: 0,
            endpoint_host: "0.0.0.0".try_into().unwrap(),
            endpoint_port: 0,
            vendor: "test".try_into().unwrap(),
            hardware_version: "test".try_into().unwrap(),
            firmware: "test".try_into().unwrap(),
            device_id: "test".try_into().unwrap(),
        };
        let expected_payload =
            stratum_core::binary_sv2::to_bytes(setup.clone()).expect("encode SetupConnection");
        let frame = OutboundFrame::from_message(AnyMessageOwned::Common(
            CommonMessagesOwned::SetupConnection(setup),
        ))
        .expect("Failed to create SetupConnection frame");
        (frame, expected_payload)
    }

    /// Returns the serialized payload (header stripped) of a received frame.
    pub(crate) fn payload_of(frame: &mut SerializedFrame) -> Vec<u8> {
        frame.payload().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixtures::{payload_of, setup_connection_frame};
    use super::*;
    use crate::key_utils::{Secp256k1PublicKey, Secp256k1SecretKey};
    use stratum_core::noise_sv2::{Initiator, Responder};

    /// Authority keypair used by the existing integration-tests fixtures
    /// (matches `integration-tests/lib/utils.rs`).
    const TEST_PUB_KEY: &str = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72";
    const TEST_PRV_KEY: &str = "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n";

    fn build_responder() -> Box<Responder> {
        let pub_key = TEST_PUB_KEY
            .parse::<Secp256k1PublicKey>()
            .unwrap()
            .into_bytes();
        let prv_key = TEST_PRV_KEY
            .parse::<Secp256k1SecretKey>()
            .unwrap()
            .into_bytes();
        Responder::from_authority_kp(&pub_key, &prv_key, Duration::from_secs(10_000)).unwrap()
    }

    fn build_initiator() -> Box<Initiator> {
        let pub_key = TEST_PUB_KEY
            .parse::<Secp256k1PublicKey>()
            .unwrap()
            .into_bytes();
        Initiator::from_raw_k(pub_key).unwrap()
    }

    /// Spike test: SV2 Noise NX handshake over an in-memory duplex pair.
    ///
    /// This validates that `NoiseGenericStream<S>` works for any
    /// `AsyncRead + AsyncWrite + Unpin + Send` `S` (here
    /// `tokio::io::DuplexStream`), proving the abstraction can be reused for
    /// the iroh transport without modifying `noise_stream.rs`.
    #[tokio::test]
    async fn noise_handshake_over_in_memory_duplex() {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();

        let (a, b) = tokio::io::duplex(64 * 1024);

        let initiator_task = tokio::spawn(async move {
            NoiseGenericStream::new(
                a,
                HandshakeRole::Initiator(build_initiator()),
                Duration::from_secs(10),
            )
            .await
        });

        let responder_stream = NoiseGenericStream::new(
            b,
            HandshakeRole::Responder(build_responder()),
            Duration::from_secs(10),
        )
        .await
        .expect("responder handshake");

        let initiator_stream = initiator_task
            .await
            .expect("initiator task")
            .expect("initiator handshake");

        let (_, mut initiator_writer) = initiator_stream.into_split();
        let (mut responder_reader, _) = responder_stream.into_split();

        let (frame, expected_payload) = setup_connection_frame();

        initiator_writer
            .write_frame(frame)
            .await
            .expect("write frame");

        let mut received = responder_reader.read_frame().await.expect("read frame");
        let decoded_payload = payload_of(&mut received);

        assert_eq!(
            decoded_payload, expected_payload,
            "round-tripped SV2 frame payload must match"
        );
    }

    /// Phase 1 spike: SV2 Noise NX over an iroh QUIC bidi stream.
    ///
    /// Two endpoints on `127.0.0.1` with explicit direct addresses — no
    /// discovery/relay involvement. Server registers ALPN `b"sv2/pool/0"`,
    /// client dials with the same. Inside the bidi stream we run the same
    /// `NoiseGenericStream` machinery used for the in-memory duplex test
    /// above, then exchange one SV2 frame.
    #[cfg(feature = "iroh-transport")]
    #[tokio::test]
    async fn iroh_endpoint_pair_roundtrip() {
        use crate::network_helpers::iroh::{alpn::SV2_POOL_ALPN, duplex::IrohDuplex};
        use ::iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets};
        use std::net::{Ipv4Addr, SocketAddrV4};

        let _ = tracing_subscriber::fmt().with_test_writer().try_init();

        // --- build the server endpoint ---
        let server_secret = SecretKey::generate();
        let server_node_id = server_secret.public();
        let server = Endpoint::builder(presets::Minimal)
            .secret_key(server_secret)
            .alpns(vec![SV2_POOL_ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .bind_addr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("bind addr v4")
            .bind()
            .await
            .expect("bind server endpoint");

        // Wait until the server has bound a real socket so we can hand its
        // address to the client without going through any discovery path.
        let server_socket = loop {
            let bound = server.bound_sockets();
            if let Some(addr) = bound.iter().find(|s| s.is_ipv4()).copied() {
                break addr;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        // --- build the client endpoint ---
        let client_secret = SecretKey::generate();
        let client = Endpoint::builder(presets::Minimal)
            .secret_key(client_secret)
            .relay_mode(RelayMode::Disabled)
            .bind_addr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("bind addr v4")
            .bind()
            .await
            .expect("bind client endpoint");

        // --- server task: accept, run Noise responder, read one frame ---
        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("accept incoming");
            let connection = incoming.await.expect("accept handshake");
            let (send, recv) = connection.accept_bi().await.expect("accept_bi");
            let duplex = IrohDuplex { send, recv };
            let stream = NoiseGenericStream::<IrohDuplex>::new(
                duplex,
                HandshakeRole::Responder(build_responder()),
                Duration::from_secs(10),
            )
            .await
            .expect("responder noise handshake");
            let (mut reader, _writer) = stream.into_split();
            let mut frame = reader.read_frame().await.expect("read frame on server");
            let payload = payload_of(&mut frame);
            // Keep the connection alive briefly so the client's writes flush.
            tokio::time::sleep(Duration::from_millis(50)).await;
            payload
        });

        // --- client side: dial, run Noise initiator, send one frame ---
        let server_addr = EndpointAddr::new(server_node_id).with_ip_addr(server_socket);
        let connection = client
            .connect(server_addr, SV2_POOL_ALPN)
            .await
            .expect("client connect");
        let (send, recv) = connection.open_bi().await.expect("open_bi");
        let duplex = IrohDuplex { send, recv };
        let stream = NoiseGenericStream::<IrohDuplex>::new(
            duplex,
            HandshakeRole::Initiator(build_initiator()),
            Duration::from_secs(10),
        )
        .await
        .expect("initiator noise handshake");
        let (_reader, mut writer) = stream.into_split();

        let (frame, expected_payload) = setup_connection_frame();

        writer.write_frame(frame).await.expect("write frame");

        let received_payload = server_task.await.expect("server task");

        assert_eq!(
            received_payload, expected_payload,
            "iroh-transported SV2 frame must round-trip unchanged"
        );
    }
}
