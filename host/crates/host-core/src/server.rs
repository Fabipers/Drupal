//! ScreenLink v1 streaming server:
//! - TCP Control/Input/Clipboard server (`--control-port`, default 19800, `TCP_NODELAY`)
//! - TCP Media fallback listener (`--media-port`, default 19801, `TCP_NODELAY`)
//! - UDP Media sender (`--media-port`, default 19801, MTU <= 1360 B via `UdpVideoFragmenter`)
//! - Full protocol state machine, PIN/Token HMAC auth, exponential IP lockout, ChaCha20-Poly1305 AEAD
//! - USB ADB monitor running `adb reverse tcp:<ctrl>` & `adb reverse tcp:<media>`

use crate::state::{unix_now, ActiveSessionView, AdbStatusView, TokenAuthOutcome};
use crate::web::{bind_local_dashboard, serve_dashboard, SharedHostState};
use anyhow::{anyhow, Result};
use host_platform::{
    AudioCaptureBackend, AudioStreamConfig, CaptureBackend, DisplayInfo, DisplaySpec,
    InputInjector, StylusEvent, VideoEncoder, VirtualDisplayBackend,
};
use screenlink_protocol::{
    derive_aead_key_from_pin, derive_aead_key_from_token, generate_nonce, verify_pin_challenge_mac,
    AeadCipher, AudioCodec, AudioConfigPayload, AudioFramePayload, AuthMethod, AuthResultPayload,
    AuthStatus, Channel, ClipboardMimeType, ClipboardSyncPayload, Direction, DisconnectPayload,
    DisconnectReason, DisplayConfigAckPayload, DisplayConfigStatus, DisplayMode, ErrorCode,
    ErrorPayload, Frame, FrameFlags, FrameHeader, HeartbeatPayload, HelloAckPayload,
    IdrRateLimiter, MessageType, Payload, PongPayload, RawFrame, TransportKind, TransportMode,
    UdpVideoFragmenter, VideoConfigPayload, VideoFramePayload, CAP_ADAPTIVE_PLAYBACK,
    CAP_AEAD_CHACHA20, CAP_CLIPBOARD, CAP_H264, CAP_MULTITOUCH, CAP_PCM16, CAP_STYLUS,
    CAP_UDP_MEDIA, DEFAULT_IDR_MIN_INTERVAL_US, FLAG_CODEC_CONFIG, FLAG_ENCRYPTED,
    FLAG_END_OF_FRAME, FLAG_KEYFRAME, HEADER_LEN,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex, RwLock};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// Factory trait allowing `host/bin` to inject the active OS backend cleanly.
pub trait HostBackendFactory: Send + Sync {
    fn create_virtual_display(&self, pref: &str) -> Box<dyn VirtualDisplayBackend>;
    fn create_capture(&self) -> Box<dyn CaptureBackend>;
    fn create_encoder(
        &self,
        width: u32,
        height: u32,
        fps: u16,
        bitrate_kbps: u32,
    ) -> Result<Box<dyn VideoEncoder>>;
    fn create_audio_capture(&self) -> Box<dyn AudioCaptureBackend>;
    fn create_input_injector(&self) -> Arc<dyn InputInjector>;
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[derive(Default)]
struct ChannelSeqs {
    seqs: HashMap<Channel, u32>,
}

impl ChannelSeqs {
    fn next(&mut self, channel: Channel) -> u32 {
        let entry = self.seqs.entry(channel).or_insert(0);
        let cur = *entry;
        *entry = cur.wrapping_add(1);
        cur
    }
}

struct SessionCrypto {
    cipher: Option<AeadCipher>,
    encrypt_outgoing: bool,
}

impl SessionCrypto {
    fn none() -> Self {
        Self {
            cipher: None,
            encrypt_outgoing: false,
        }
    }
}

/// Runs the complete ScreenLink host server (Web Dashboard + Control TCP + Media TCP/UDP + ADB monitor).
pub async fn run_host(
    state: SharedHostState,
    backend_factory: Arc<dyn HostBackendFactory>,
) -> Result<()> {
    let (bind_ip, control_port, media_port, ui_port) = {
        let g = state.read().await;
        let bind_ip = if g.config.usb_only {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            g.config.bind_ip
        };
        (
            bind_ip,
            g.config.control_port,
            g.config.media_port,
            g.config.ui_port,
        )
    };

    let ctrl_addr = SocketAddr::new(bind_ip, control_port);
    let ctrl_listener = TcpListener::bind(ctrl_addr).await?;
    let actual_ctrl_port = ctrl_listener.local_addr()?.port();

    let media_addr = SocketAddr::new(bind_ip, media_port);
    let media_tcp_listener = TcpListener::bind(media_addr).await?;
    let actual_media_port = media_tcp_listener.local_addr()?.port();

    let udp_socket = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, actual_media_port)).await?);

    let (ui_listener, actual_ui_port) = bind_local_dashboard(ui_port).await?;

    {
        let mut g = state.write().await;
        g.config.control_port = actual_ctrl_port;
        g.config.media_port = actual_media_port;
        g.config.ui_port = actual_ui_port;
    }

    info!(
        control = %format!("{bind_ip}:{actual_ctrl_port}"),
        media = %format!("{bind_ip}:{actual_media_port}"),
        dashboard = %format!("http://127.0.0.1:{actual_ui_port}"),
        "ScreenLink host started"
    );

    // Pending TCP media socket accepted on `:media_port` for the active session.
    let pending_media_tcp: Arc<Mutex<Option<OwnedWriteHalf>>> = Arc::new(Mutex::new(None));
    let media_tcp_slot = pending_media_tcp.clone();
    tokio::spawn(async move {
        loop {
            match media_tcp_listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    debug!(%peer, "accepted secondary TCP media connection");
                    let (_r, w) = stream.into_split();
                    let mut guard = media_tcp_slot.lock().await;
                    *guard = Some(w);
                }
                Err(err) => {
                    warn!(%err, "media TCP accept error");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    // Background ADB USB reverse monitor.
    let adb_state = state.clone();
    tokio::spawn(async move {
        adb_monitor_loop(adb_state, actual_ctrl_port, actual_media_port).await;
    });

    // Local Web Dashboard HTTP/WS server.
    let ui_state = state.clone();
    tokio::spawn(async move {
        if let Err(err) = serve_dashboard(ui_listener, ui_state).await {
            error!(%err, "web dashboard terminated unexpectedly");
        }
    });

    // Native Bonjour (`dns-sd`) / Avahi mDNS LAN advertisement so Android tablets auto-discover this host.
    let _mdns_child = {
        let g = state.read().await;
        if !g.config.usb_only && !g.config.disable_mdns {
            spawn_mdns_advertiser(
                &g.config.host_name,
                &g.host_id,
                crate::state::os_type_slug(g.config.os_type),
                actual_ctrl_port,
                actual_media_port,
            )
        } else {
            None
        }
    };

    // Main TCP control accept loop.
    loop {
        let (stream, peer_addr) = ctrl_listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let state_clone = state.clone();
        let factory_clone = backend_factory.clone();
        let udp_clone = udp_socket.clone();
        let media_tcp_clone = pending_media_tcp.clone();

        tokio::spawn(async move {
            if let Err(err) = handle_client(
                stream,
                peer_addr,
                state_clone,
                factory_clone,
                udp_clone,
                media_tcp_clone,
            )
            .await
            {
                debug!(%peer_addr, %err, "client session ended");
            }
        });
    }
}

async fn read_wire_frame(
    reader: &mut OwnedReadHalf,
    crypto: &SessionCrypto,
) -> Result<(FrameHeader, Payload)> {
    let mut hdr_buf = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr_buf).await?;
    let header = FrameHeader::decode(&hdr_buf)?;
    header.validate_payload_len(TransportKind::Tcp)?;
    let mut payload_bytes = vec![0u8; header.payload_len as usize];
    if !payload_bytes.is_empty() {
        reader.read_exact(&mut payload_bytes).await?;
    }

    let plaintext = if header.flags.contains(FLAG_ENCRYPTED) {
        let cipher = crypto
            .cipher
            .as_ref()
            .ok_or_else(|| anyhow!("encrypted frame received without active AEAD cipher"))?;
        let raw = RawFrame {
            header,
            payload: payload_bytes,
        };
        cipher
            .decrypt_frame(&raw, Direction::ClientToHost)?
            .payload
    } else {
        payload_bytes
    };

    let payload = Payload::decode(header.msg_type, &plaintext)?;
    Ok((header, payload))
}

async fn write_wire_frame(
    writer: &Arc<Mutex<OwnedWriteHalf>>,
    seqs: &Arc<Mutex<ChannelSeqs>>,
    crypto: &Arc<RwLock<SessionCrypto>>,
    msg_type: MessageType,
    extra_flags: u8,
    payload: &Payload,
) -> Result<()> {
    let channel = msg_type.channel();
    let seq = {
        let mut s = seqs.lock().await;
        s.next(channel)
    };
    let wire_bytes = {
        let c = crypto.read().await;
        if c.encrypt_outgoing {
            if let Some(ref cipher) = c.cipher {
                let plain = payload.encode()?;
                let raw = RawFrame::new(
                    msg_type,
                    FrameFlags::from_bits(extra_flags),
                    seq,
                    now_us(),
                    plain,
                )?;
                let enc = cipher.encrypt_frame_for_transport(
                    &raw,
                    Direction::HostToClient,
                    TransportKind::Tcp,
                )?;
                enc.encode_packet(TransportKind::Tcp)?
            } else {
                Frame::new(
                    FrameFlags::from_bits(extra_flags),
                    seq,
                    now_us(),
                    payload.clone(),
                )
                .encode_packet(TransportKind::Tcp)?
            }
        } else {
            Frame::new(
                FrameFlags::from_bits(extra_flags),
                seq,
                now_us(),
                payload.clone(),
            )
            .encode_packet(TransportKind::Tcp)?
        }
    };

    let mut w = writer.lock().await;
    w.write_all(&wire_bytes).await?;
    Ok(())
}

async fn send_error_and_close(
    writer: &Arc<Mutex<OwnedWriteHalf>>,
    seqs: &Arc<Mutex<ChannelSeqs>>,
    crypto: &Arc<RwLock<SessionCrypto>>,
    code: ErrorCode,
    msg: impl Into<String>,
) {
    let payload = Payload::Error(ErrorPayload {
        error_code: code,
        msg: msg.into(),
    });
    let _ = write_wire_frame(writer, seqs, crypto, MessageType::Error, 0, &payload).await;
}

async fn handle_client(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: SharedHostState,
    backend_factory: Arc<dyn HostBackendFactory>,
    udp_socket: Arc<UdpSocket>,
    pending_media_tcp: Arc<Mutex<Option<OwnedWriteHalf>>>,
) -> Result<()> {
    let (mut reader, writer_raw) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer_raw));
    let seqs = Arc::new(Mutex::new(ChannelSeqs::default()));
    let crypto = Arc::new(RwLock::new(SessionCrypto::none()));

    // --- Stage 1: Expect HELLO ---
    let (_hello_hdr, hello_payload) = match tokio::time::timeout(
        Duration::from_secs(10),
        read_wire_frame(&mut reader, &SessionCrypto::none()),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            send_error_and_close(
                &writer,
                &seqs,
                &crypto,
                ErrorCode::ProtocolError,
                format!("invalid initial frame: {err}"),
            )
            .await;
            return Err(err);
        }
        Err(_) => return Err(anyhow!("handshake timeout")),
    };

    let hello = match hello_payload {
        Payload::Hello(h) => h,
        _ => {
            send_error_and_close(
                &writer,
                &seqs,
                &crypto,
                ErrorCode::ProtocolError,
                "expected HELLO as first message",
            )
            .await;
            return Err(anyhow!("expected HELLO"));
        }
    };

    let session_nonce = generate_nonce();
    let host_caps = CAP_H264
        | CAP_PCM16
        | CAP_STYLUS
        | CAP_MULTITOUCH
        | CAP_UDP_MEDIA
        | CAP_AEAD_CHACHA20
        | CAP_CLIPBOARD
        | CAP_ADAPTIVE_PLAYBACK;
    let client_wants_aead = (hello.caps_flags & CAP_AEAD_CHACHA20) != 0;

    let hello_ack = {
        let g = state.read().await;
        HelloAckPayload {
            host_proto_ver: 1,
            caps_flags: host_caps,
            os_type: g.config.os_type,
            auth_required: true,
            udp_media_port: g.config.media_port,
            session_nonce,
            host_name: g.config.host_name.clone(),
        }
    };
    write_wire_frame(
        &writer,
        &seqs,
        &crypto,
        MessageType::HelloAck,
        0,
        &Payload::HelloAck(hello_ack),
    )
    .await?;

    // --- Stage 2: Authenticate (PIN HMAC or Token HMAC) ---
    let authed_device_id;
    let mut authed_device_name = hello.device_name.clone();
    let mut session_aead_cipher: Option<AeadCipher> = None;

    loop {
        let (_hdr, payload) = match tokio::time::timeout(
            Duration::from_secs(30),
            read_wire_frame(&mut reader, &SessionCrypto::none()),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                send_error_and_close(
                    &writer,
                    &seqs,
                    &crypto,
                    ErrorCode::ProtocolError,
                    format!("frame error during auth: {e}"),
                )
                .await;
                return Err(e);
            }
            Err(_) => return Err(anyhow!("auth timeout")),
        };

        match payload {
            Payload::AuthRequest(req) => {
                let now = Instant::now();
                let mut g = state.write().await;
                if g.rate_limiter.is_locked(peer_addr.ip(), now) {
                    drop(g);
                    write_wire_frame(
                        &writer,
                        &seqs,
                        &crypto,
                        MessageType::AuthResult,
                        0,
                        &Payload::AuthResult(AuthResultPayload {
                            status: AuthStatus::RateLimited,
                            session_token: [0u8; 32],
                        }),
                    )
                    .await?;
                    continue;
                }

                match req.auth_method {
                    AuthMethod::PinHmac => {
                        let pin_ok = verify_pin_challenge_mac(
                            &g.pin,
                            &session_nonce,
                            &req.client_nonce,
                            &req.hmac_sha256,
                        )
                        .unwrap_or(false);
                        if pin_ok {
                            g.rate_limiter.record_success(peer_addr.ip());
                            let (dev_id, token) = g.issue_paired_device(&hello.device_name);
                            authed_device_id = dev_id;
                            if let Ok(key) =
                                derive_aead_key_from_pin(&g.pin, &session_nonce, &req.client_nonce)
                            {
                                session_aead_cipher = Some(AeadCipher::new(key));
                            }
                            drop(g);
                            write_wire_frame(
                                &writer,
                                &seqs,
                                &crypto,
                                MessageType::AuthResult,
                                0,
                                &Payload::AuthResult(AuthResultPayload {
                                    status: AuthStatus::Ok,
                                    session_token: token,
                                }),
                            )
                            .await?;
                            break;
                        } else {
                            let locked = g.rate_limiter.record_failure(peer_addr.ip(), now);
                            drop(g);
                            let status = if locked {
                                AuthStatus::RateLimited
                            } else {
                                AuthStatus::InvalidPin
                            };
                            write_wire_frame(
                                &writer,
                                &seqs,
                                &crypto,
                                MessageType::AuthResult,
                                0,
                                &Payload::AuthResult(AuthResultPayload {
                                    status,
                                    session_token: [0u8; 32],
                                }),
                            )
                            .await?;
                        }
                    }
                    AuthMethod::TokenHmac => {
                        match g.verify_token_challenge(
                            &session_nonce,
                            &req.client_nonce,
                            &req.hmac_sha256,
                        ) {
                            TokenAuthOutcome::Valid {
                                device_id,
                                device_name,
                                token,
                            } => {
                                g.rate_limiter.record_success(peer_addr.ip());
                                authed_device_id = device_id;
                                authed_device_name = device_name;
                                if let Ok(key) = derive_aead_key_from_token(
                                    &token,
                                    &session_nonce,
                                    &req.client_nonce,
                                ) {
                                    session_aead_cipher = Some(AeadCipher::new(key));
                                }
                                drop(g);
                                write_wire_frame(
                                    &writer,
                                    &seqs,
                                    &crypto,
                                    MessageType::AuthResult,
                                    0,
                                    &Payload::AuthResult(AuthResultPayload {
                                        status: AuthStatus::Ok,
                                        session_token: token,
                                    }),
                                )
                                .await?;
                                break;
                            }
                            TokenAuthOutcome::Revoked => {
                                drop(g);
                                write_wire_frame(
                                    &writer,
                                    &seqs,
                                    &crypto,
                                    MessageType::AuthResult,
                                    0,
                                    &Payload::AuthResult(AuthResultPayload {
                                        status: AuthStatus::TokenRevoked,
                                        session_token: [0u8; 32],
                                    }),
                                )
                                .await?;
                            }
                            TokenAuthOutcome::Invalid => {
                                let locked = g.rate_limiter.record_failure(peer_addr.ip(), now);
                                drop(g);
                                let status = if locked {
                                    AuthStatus::RateLimited
                                } else {
                                    AuthStatus::InvalidToken
                                };
                                write_wire_frame(
                                    &writer,
                                    &seqs,
                                    &crypto,
                                    MessageType::AuthResult,
                                    0,
                                    &Payload::AuthResult(AuthResultPayload {
                                        status,
                                        session_token: [0u8; 32],
                                    }),
                                )
                                .await?;
                            }
                        }
                    }
                }
            }
            Payload::Ping(ping) => {
                let t2 = now_us();
                write_wire_frame(
                    &writer,
                    &seqs,
                    &crypto,
                    MessageType::Pong,
                    0,
                    &Payload::Pong(PongPayload {
                        ping_id: ping.ping_id,
                        t1_sender_us: ping.t1_sender_us,
                        t2_recv_us: t2,
                        t3_send_us: now_us(),
                    }),
                )
                .await?;
            }
            Payload::Disconnect(_) => return Ok(()),
            _ => {
                send_error_and_close(
                    &writer,
                    &seqs,
                    &crypto,
                    ErrorCode::Unauthenticated,
                    "authentication required before control or media commands",
                )
                .await;
                return Err(anyhow!("unauthenticated command rejected"));
            }
        }
    }

    // Install AEAD cipher for decryption (and enable outgoing encryption once client encrypts).
    if let Some(cipher) = session_aead_cipher {
        let mut c = crypto.write().await;
        c.cipher = Some(cipher);
    }

    let session_id = Uuid::new_v4().to_string();
    let (disconnect_tx, mut disconnect_rx) = watch::channel(false);
    let (force_idr_tx, force_idr_rx) = watch::channel(0u64);
    let (bitrate_tx, bitrate_rx) = watch::channel(18_000u32);
    let input_injector = backend_factory.create_input_injector();
    let display_pref = state.read().await.config.display_backend_pref.clone();
    let vdisplay = Arc::new(Mutex::new(backend_factory.create_virtual_display(&display_pref)));
    let active_display_info: Arc<RwLock<Option<DisplayInfo>>> = Arc::new(RwLock::new(None));
    let idr_limiter = Arc::new(Mutex::new(IdrRateLimiter::new(DEFAULT_IDR_MIN_INTERVAL_US)));
    let stream_stop = Arc::new(AtomicBool::new(false));
    let mut stream_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut audio_task: Option<tokio::task::JoinHandle<()>> = None;

    {
        let mut g = state.write().await;
        // Signal any previous session to disconnect.
        if let Some(prev) = g.disconnect_signal.take() {
            let _ = prev.send(true);
        }
        g.disconnect_signal = Some(disconnect_tx.clone());
        g.force_idr_signal = Some(force_idr_tx.clone());
        g.bitrate_signal = Some(bitrate_tx.clone());
        g.active_session = Some(ActiveSessionView {
            session_id: session_id.clone(),
            device_id: authed_device_id.clone(),
            device_name: authed_device_name.clone(),
            peer_ip: peer_addr.ip().to_string(),
            transport: "tcp".to_string(),
            encrypted: false,
            encoder_name: "openh264-sw".to_string(),
            actual_width: g.display_config.width,
            actual_height: g.display_config.height,
            actual_fps: g.display_config.fps,
            actual_mode: g.display_config.mode.clone(),
            connected_at_unix: unix_now(),
        });
    }

    let hb_start = Instant::now();
    let mut hb_interval = tokio::time::interval(Duration::from_secs(1));

    // --- Stage 3: Active session loop ---
    let loop_result: Result<()> = loop {
        let crypto_snapshot = {
            let c = crypto.read().await;
            SessionCrypto {
                cipher: c.cipher.clone(),
                encrypt_outgoing: c.encrypt_outgoing,
            }
        };

        tokio::select! {
            changed = disconnect_rx.changed() => {
                if changed.is_ok() && *disconnect_rx.borrow() {
                    let _ = write_wire_frame(
                        &writer,
                        &seqs,
                        &crypto,
                        MessageType::Disconnect,
                        0,
                        &Payload::Disconnect(DisconnectPayload {
                            reason: DisconnectReason::HostShutdown,
                        }),
                    ).await;
                    break Ok(());
                }
            }
            _ = hb_interval.tick() => {
                let _ = write_wire_frame(
                    &writer,
                    &seqs,
                    &crypto,
                    MessageType::Heartbeat,
                    0,
                    &Payload::Heartbeat(HeartbeatPayload {
                        uptime_ms: hb_start.elapsed().as_millis() as u64,
                    }),
                ).await;
            }
            res = read_wire_frame(&mut reader, &crypto_snapshot) => {
                let (hdr, payload) = match res {
                    Ok(pair) => pair,
                    Err(e) => break Err(e),
                };

                // If client negotiated AEAD and sends an encrypted packet, activate outgoing AEAD too.
                if client_wants_aead && hdr.flags.contains(FLAG_ENCRYPTED) {
                    let mut c = crypto.write().await;
                    if c.cipher.is_some() && !c.encrypt_outgoing {
                        c.encrypt_outgoing = true;
                        let mut g = state.write().await;
                        if let Some(ref mut s) = g.active_session {
                            s.encrypted = true;
                        }
                        g.telemetry.encrypted = true;
                    }
                }

                match payload {
                    Payload::DisplayConfigReq(req) => {
                        // Stop existing streaming loops cleanly before reconfiguring.
                        stream_stop.store(true, Ordering::SeqCst);
                        if let Some(h) = stream_task.take() { let _ = h.await; }
                        if let Some(h) = audio_task.take() { let _ = h.await; }
                        stream_stop.store(false, Ordering::SeqCst);

                        let spec = DisplaySpec {
                            width: req.width,
                            height: req.height,
                            fps: req.fps,
                            dpi: req.dpi,
                            mode: req.display_mode,
                            rotation: req.rotation,
                        }.sanitized();

                        let disp_info = {
                            let mut vd = vdisplay.lock().await;
                            vd.create_or_attach(&spec)?
                        };
                        *active_display_info.write().await = Some(disp_info.clone());

                        let bitrate_kbps = req.bitrate_kbps.clamp(1_000, 80_000);
                        let _ = bitrate_tx.send(bitrate_kbps);

                        let encoder = backend_factory.create_encoder(
                            disp_info.bounds.width,
                            disp_info.bounds.height,
                            disp_info.fps,
                            bitrate_kbps,
                        )?;
                        let enc_name = encoder.name().to_string();
                        let enc_hw = encoder.is_hardware();
                        let enc_codec = encoder.codec();

                        let use_udp = req.transport_mode == TransportMode::UdpMedia
                            && req.client_udp_port > 0;
                        let udp_target = if use_udp {
                            Some(SocketAddr::new(peer_addr.ip(), req.client_udp_port))
                        } else {
                            None
                        };

                        let ack_status = if req.display_mode == DisplayMode::Extend
                            && disp_info.actual_mode == DisplayMode::Mirror
                        {
                            DisplayConfigStatus::FallbackMirror
                        } else {
                            DisplayConfigStatus::Ok
                        };

                        {
                            let mut g = state.write().await;
                            g.display_config.width = disp_info.bounds.width as u16;
                            g.display_config.height = disp_info.bounds.height as u16;
                            g.display_config.fps = disp_info.fps;
                            g.display_config.bitrate_kbps = bitrate_kbps;
                            g.display_config.mode = if disp_info.actual_mode == DisplayMode::Mirror {
                                "mirror".to_string()
                            } else {
                                "extend".to_string()
                            };
                            let mode_str = g.display_config.mode.clone();
                            if let Some(ref mut s) = g.active_session {
                                s.transport = if use_udp { "udp" } else { "tcp" }.to_string();
                                s.encoder_name = enc_name.clone();
                                s.actual_width = disp_info.bounds.width as u16;
                                s.actual_height = disp_info.bounds.height as u16;
                                s.actual_fps = disp_info.fps;
                                s.actual_mode = mode_str;
                            }
                            g.telemetry.encoder_name = enc_name.clone();
                            g.telemetry.is_hardware_encoder = enc_hw;
                            g.telemetry.transport = if use_udp { "udp" } else { "tcp" }.to_string();
                            g.telemetry.bitrate_kbps = bitrate_kbps;
                        }

                        write_wire_frame(
                            &writer,
                            &seqs,
                            &crypto,
                            MessageType::DisplayConfigAck,
                            0,
                            &Payload::DisplayConfigAck(DisplayConfigAckPayload {
                                status: ack_status,
                                actual_w: disp_info.bounds.width as u16,
                                actual_h: disp_info.bounds.height as u16,
                                actual_fps: disp_info.fps,
                                actual_codec: enc_codec,
                                actual_bitrate_kbps: bitrate_kbps,
                                actual_display_mode: disp_info.actual_mode,
                                encoder_name: enc_name,
                            }),
                        ).await?;

                        // Select media TCP writer: secondary `:19801` socket if connected, else control socket.
                        let media_tcp_writer: Arc<Mutex<OwnedWriteHalf>> = {
                            let mut slot = pending_media_tcp.lock().await;
                            if let Some(w) = slot.take() {
                                Arc::new(Mutex::new(w))
                            } else {
                                writer.clone()
                            }
                        };

                        // Launch video streaming task.
                        let capture = backend_factory.create_capture();
                        let v_stop = stream_stop.clone();
                        let v_state = state.clone();
                        let v_seqs = seqs.clone();
                        let v_crypto = crypto.clone();
                        let v_udp = udp_socket.clone();
                        let v_media_w = media_tcp_writer.clone();
                        let v_idr_rx = force_idr_rx.clone();
                        let v_br_rx = bitrate_rx.clone();
                        let v_disp = disp_info.clone();

                        stream_task = Some(tokio::spawn(async move {
                            video_stream_loop(
                                capture,
                                encoder,
                                v_disp,
                                v_stop,
                                v_state,
                                v_media_w,
                                v_udp,
                                udp_target,
                                v_seqs,
                                v_crypto,
                                v_idr_rx,
                                v_br_rx,
                            ).await;
                        }));

                        // Launch audio streaming task if requested.
                        if req.audio_codec != AudioCodec::Off {
                            let audio_cfg = AudioStreamConfig {
                                codec: AudioCodec::Pcm16Le,
                                sample_rate: 48_000,
                                channels: 2,
                                frame_samples: 480,
                            };
                            let a_cap = backend_factory.create_audio_capture();
                            let a_stop = stream_stop.clone();
                            let a_state = state.clone();
                            let a_seqs = seqs.clone();
                            let a_crypto = crypto.clone();
                            let a_udp = udp_socket.clone();
                            let a_media_w = media_tcp_writer.clone();

                            audio_task = Some(tokio::spawn(async move {
                                audio_stream_loop(
                                    a_cap,
                                    audio_cfg,
                                    a_stop,
                                    a_state,
                                    a_media_w,
                                    a_udp,
                                    udp_target,
                                    a_seqs,
                                    a_crypto,
                                ).await;
                            }));
                        }
                    }
                    Payload::Ping(ping) => {
                        let t2 = now_us();
                        write_wire_frame(
                            &writer,
                            &seqs,
                            &crypto,
                            MessageType::Pong,
                            0,
                            &Payload::Pong(PongPayload {
                                ping_id: ping.ping_id,
                                t1_sender_us: ping.t1_sender_us,
                                t2_recv_us: t2,
                                t3_send_us: now_us(),
                            }),
                        ).await?;
                    }
                    Payload::Heartbeat(_) => {}
                    Payload::IdrRequest(_req) => {
                        let mut lim = idr_limiter.lock().await;
                        if lim.try_acquire(now_us()) {
                            let next = force_idr_tx.borrow().wrapping_add(1);
                            let _ = force_idr_tx.send(next);
                        }
                    }
                    Payload::BitrateAdapt(ba) => {
                        let target = ba.target_bitrate_kbps.clamp(1_000, 80_000);
                        let _ = bitrate_tx.send(target);
                        let mut g = state.write().await;
                        g.telemetry.bitrate_kbps = target;
                        g.telemetry.rtt_ms = ba.rtt_us as f32 / 1000.0;
                    }
                    Payload::InputMouseMove(m) => {
                        if let Some(ref d) = *active_display_info.read().await {
                            let (rel, x, y) = match m {
                                screenlink_protocol::InputMouseMovePayload::Absolute { x_norm, y_norm } => {
                                    (false, x_norm as i32, y_norm as i32)
                                }
                                screenlink_protocol::InputMouseMovePayload::Relative { dx, dy } => {
                                    (true, dx as i32, dy as i32)
                                }
                            };
                            let _ = input_injector.inject_mouse_move(d.bounds, rel, x, y);
                            state.write().await.telemetry.input_events_received += 1;
                        }
                    }
                    Payload::InputMouseBtn(b) => {
                        if let Some(ref d) = *active_display_info.read().await {
                            let _ = input_injector.inject_mouse_btn(
                                d.bounds,
                                b.button,
                                b.state,
                                b.x_norm,
                                b.y_norm,
                            );
                            state.write().await.telemetry.input_events_received += 1;
                        }
                    }
                    Payload::InputMouseScroll(s) => {
                        if let Some(ref d) = *active_display_info.read().await {
                            let _ = input_injector.inject_scroll(
                                d.bounds,
                                s.dx_px,
                                s.dy_px,
                                s.x_norm,
                                s.y_norm,
                            );
                            state.write().await.telemetry.input_events_received += 1;
                        }
                    }
                    Payload::InputKey(k) => {
                        let _ = input_injector.inject_key(
                            k.usb_hid_usage,
                            k.state == screenlink_protocol::ButtonState::Down,
                            k.modifiers,
                            &k.utf8,
                        );
                        state.write().await.telemetry.input_events_received += 1;
                    }
                    Payload::InputTouch(t) => {
                        if let Some(ref d) = *active_display_info.read().await {
                            let _ = input_injector.inject_touch(d.bounds, &t.pointers);
                            state.write().await.telemetry.input_events_received += 1;
                        }
                    }
                    Payload::InputStylus(st) => {
                        if let Some(ref d) = *active_display_info.read().await {
                            let _ = input_injector.inject_stylus(
                                d.bounds,
                                StylusEvent {
                                    action: st.action,
                                    tool_flags: st.tool_flags,
                                    x_norm: st.x_norm,
                                    y_norm: st.y_norm,
                                    pressure: st.pressure,
                                    tilt_x_deg: st.tilt_x_deg,
                                    tilt_y_deg: st.tilt_y_deg,
                                    orientation: st.orientation,
                                },
                            );
                            state.write().await.telemetry.input_events_received += 1;
                        }
                    }
                    Payload::ClipboardSync(clip) => {
                        let mut g = state.write().await;
                        if g.display_config.clipboard_enabled
                            && g.clipboard.accept_remote(&clip.text, clip.seq)
                        {
                            g.telemetry.clipboard_syncs += 1;
                        }
                    }
                    Payload::Disconnect(_) => {
                        break Ok(());
                    }
                    _ => {}
                }
            }
        }
    };

    // Deterministic cleanup: stop streams, release ALL held keys/buttons, destroy virtual display.
    stream_stop.store(true, Ordering::SeqCst);
    if let Some(h) = stream_task.take() {
        let _ = h.await;
    }
    if let Some(h) = audio_task.take() {
        let _ = h.await;
    }
    let _ = input_injector.release_all_held();
    if let Some(disp) = active_display_info.read().await.clone() {
        let mut vd = vdisplay.lock().await;
        let _ = vd.destroy(&disp.id);
    }

    {
        let mut g = state.write().await;
        if g.active_session
            .as_ref()
            .map(|s| s.session_id == session_id)
            .unwrap_or(false)
        {
            g.active_session = None;
            g.disconnect_signal = None;
            g.force_idr_signal = None;
            g.bitrate_signal = None;
        }
    }

    loop_result
}

#[allow(clippy::too_many_arguments)]
async fn video_stream_loop(
    mut capture: Box<dyn CaptureBackend>,
    mut encoder: Box<dyn VideoEncoder>,
    display: DisplayInfo,
    stop: Arc<AtomicBool>,
    state: SharedHostState,
    media_tcp_writer: Arc<Mutex<OwnedWriteHalf>>,
    udp_socket: Arc<UdpSocket>,
    udp_target: Option<SocketAddr>,
    seqs: Arc<Mutex<ChannelSeqs>>,
    crypto: Arc<RwLock<SessionCrypto>>,
    force_idr_rx: watch::Receiver<u64>,
    bitrate_rx: watch::Receiver<u32>,
) {
    if let Err(err) = capture.start(&display, display.fps) {
        warn!(%err, "failed to start capture backend");
        return;
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<host_platform::EncodedPacket>(2);
    let stop_enc = stop.clone();
    let enc_idr_rx = force_idr_rx;
    let enc_br_rx = bitrate_rx;

    // Dedicated blocking capture+encode thread so encoding never stalls the Tokio runtime.
    let enc_handle = tokio::task::spawn_blocking(move || {
        let mut last_idr_counter = *enc_idr_rx.borrow();
        let mut last_bitrate = *enc_br_rx.borrow();
        let mut pending_idr = true;

        while !stop_enc.load(Ordering::Relaxed) {
            let cur_br = *enc_br_rx.borrow();
            if cur_br != last_bitrate {
                let _ = encoder.set_bitrate_kbps(cur_br);
                last_bitrate = cur_br;
            }
            let cur_idr = *enc_idr_rx.borrow();
            if cur_idr != last_idr_counter {
                pending_idr = true;
                last_idr_counter = cur_idr;
            }

            match capture.next_frame(50) {
                Ok(Some(frame)) => {
                    let force_idr = pending_idr;
                    match encoder.encode(&frame, force_idr) {
                        Ok(pkt) => {
                            if force_idr {
                                pending_idr = false;
                            }
                            if tx.blocking_send(pkt).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(%e, "video encode error");
                        }
                    }
                }
                Ok(None) => continue,
                Err(e) => {
                    warn!(%e, "capture error");
                    break;
                }
            }
        }
        capture.stop();
    });

    let mut frame_id: u32 = 1;
    let mut sent_config = false;
    let mut fps_window_start = Instant::now();
    let mut fps_window_frames: u32 = 0;

    while let Some(pkt) = rx.recv().await {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(ref cfg) = pkt.codec_config {
            if !sent_config || pkt.is_keyframe {
                let cfg_payload = Payload::VideoConfig(VideoConfigPayload {
                    config_annex_b: cfg.clone(),
                });
                if let Some(target) = udp_target {
                    let _ = send_udp_payload(
                        &udp_socket,
                        target,
                        &seqs,
                        &crypto,
                        MessageType::VideoConfig,
                        FLAG_CODEC_CONFIG,
                        &cfg_payload,
                    )
                    .await;
                } else {
                    let _ = write_wire_frame(
                        &media_tcp_writer,
                        &seqs,
                        &crypto,
                        MessageType::VideoConfig,
                        FLAG_CODEC_CONFIG,
                        &cfg_payload,
                    )
                    .await;
                }
                sent_config = true;
            }
        }

        if let Some(target) = udp_target {
            let encrypted = {
                let c = crypto.read().await;
                c.encrypt_outgoing && c.cipher.is_some()
            };
            let frag = UdpVideoFragmenter::new(encrypted);
            let meta = screenlink_protocol::VideoFrameMeta {
                frame_id,
                capture_pts_us: pkt.capture_pts_us,
                encode_us: pkt.encode_us,
                is_keyframe: pkt.is_keyframe,
                has_codec_config: pkt.codec_config.is_some(),
            };
            if let Ok(frags) = frag.fragment(meta, &pkt.data) {
                let total_frags = frags.len();
                for (idx, vf) in frags.into_iter().enumerate() {
                    let payload = Payload::VideoFrame(vf.payload);
                    if send_udp_payload(
                        &udp_socket,
                        target,
                        &seqs,
                        &crypto,
                        MessageType::VideoFrame,
                        vf.flags.bits(),
                        &payload,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                    // Gentle burst pacing on large multi-fragment keyframes prevents Wi-Fi UDP TX drops
                    if total_frags > 16 && (idx & 7) == 7 {
                        tokio::task::yield_now().await;
                    }
                }
            }
        } else {
            let mut flags = FLAG_END_OF_FRAME;
            if pkt.is_keyframe {
                flags |= FLAG_KEYFRAME;
            }
            let payload = Payload::VideoFrame(VideoFramePayload {
                frame_id,
                frag_idx: 0,
                frag_count: 1,
                capture_pts_us: pkt.capture_pts_us,
                encode_us: pkt.encode_us,
                nalu_bytes: pkt.data,
            });
            if write_wire_frame(
                &media_tcp_writer,
                &seqs,
                &crypto,
                MessageType::VideoFrame,
                flags,
                &payload,
            )
            .await
            .is_err()
            {
                break;
            }
        }

        frame_id = frame_id.wrapping_add(1);
        fps_window_frames += 1;

        let elapsed = fps_window_start.elapsed();
        let mut g = state.write().await;
        g.telemetry.frames_sent += 1;
        if pkt.is_keyframe {
            g.telemetry.idr_count += 1;
        }
        g.telemetry.encode_ms = pkt.encode_us as f32 / 1000.0;
        if elapsed >= Duration::from_millis(500) {
            g.telemetry.fps = fps_window_frames as f32 / elapsed.as_secs_f32();
            fps_window_start = Instant::now();
            fps_window_frames = 0;
        }
    }

    stop.store(true, Ordering::SeqCst);
    let _ = enc_handle.await;
}

#[allow(clippy::too_many_arguments)]
async fn audio_stream_loop(
    mut audio_cap: Box<dyn AudioCaptureBackend>,
    config: AudioStreamConfig,
    stop: Arc<AtomicBool>,
    state: SharedHostState,
    media_tcp_writer: Arc<Mutex<OwnedWriteHalf>>,
    udp_socket: Arc<UdpSocket>,
    udp_target: Option<SocketAddr>,
    seqs: Arc<Mutex<ChannelSeqs>>,
    crypto: Arc<RwLock<SessionCrypto>>,
) {
    if audio_cap.start(config).is_err() {
        return;
    }
    let cfg_payload = Payload::AudioConfig(AudioConfigPayload {
        codec: config.codec,
        sample_rate: config.sample_rate,
        channels: config.channels,
        frame_samples: config.frame_samples,
    });
    if let Some(target) = udp_target {
        let _ = send_udp_payload(
            &udp_socket,
            target,
            &seqs,
            &crypto,
            MessageType::AudioConfig,
            FLAG_CODEC_CONFIG,
            &cfg_payload,
        )
        .await;
    } else {
        let _ = write_wire_frame(
            &media_tcp_writer,
            &seqs,
            &crypto,
            MessageType::AudioConfig,
            FLAG_CODEC_CONFIG,
            &cfg_payload,
        )
        .await;
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let stop_a = stop.clone();
    let cap_handle = tokio::task::spawn_blocking(move || {
        while !stop_a.load(Ordering::Relaxed) {
            match audio_cap.next_chunk(50) {
                Ok(Some(chunk)) => {
                    if tx.blocking_send(chunk).is_err() {
                        break;
                    }
                }
                Ok(None) => continue,
                Err(_) => break,
            }
        }
        audio_cap.stop();
    });

    while let Some(chunk) = rx.recv().await {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // Keep UDP audio chunks within MTU when UDP is active.
        if udp_target.is_some() && chunk.data.len() > 1200 {
            continue;
        }
        let payload = Payload::AudioFrame(AudioFramePayload {
            audio_pts_us: chunk.pts_us,
            sample_count: chunk.sample_count,
            data: chunk.data,
        });
        let send_res = if let Some(target) = udp_target {
            send_udp_payload(
                &udp_socket,
                target,
                &seqs,
                &crypto,
                MessageType::AudioFrame,
                FLAG_END_OF_FRAME,
                &payload,
            )
            .await
        } else {
            write_wire_frame(
                &media_tcp_writer,
                &seqs,
                &crypto,
                MessageType::AudioFrame,
                FLAG_END_OF_FRAME,
                &payload,
            )
            .await
        };
        if send_res.is_err() {
            break;
        }
        state.write().await.telemetry.audio_frames_sent += 1;
    }

    stop.store(true, Ordering::SeqCst);
    let _ = cap_handle.await;
}

async fn send_udp_payload(
    udp_socket: &UdpSocket,
    target: SocketAddr,
    seqs: &Arc<Mutex<ChannelSeqs>>,
    crypto: &Arc<RwLock<SessionCrypto>>,
    msg_type: MessageType,
    extra_flags: u8,
    payload: &Payload,
) -> Result<()> {
    let channel = msg_type.channel();
    let seq = {
        let mut s = seqs.lock().await;
        s.next(channel)
    };
    let wire_bytes = {
        let c = crypto.read().await;
        if c.encrypt_outgoing {
            if let Some(ref cipher) = c.cipher {
                let plain = payload.encode()?;
                let raw = RawFrame::new(
                    msg_type,
                    FrameFlags::from_bits(extra_flags),
                    seq,
                    now_us(),
                    plain,
                )?;
                let enc = cipher.encrypt_frame_for_transport(
                    &raw,
                    Direction::HostToClient,
                    TransportKind::Udp,
                )?;
                enc.encode_packet(TransportKind::Udp)?
            } else {
                Frame::new(
                    FrameFlags::from_bits(extra_flags),
                    seq,
                    now_us(),
                    payload.clone(),
                )
                .encode_packet(TransportKind::Udp)?
            }
        } else {
            Frame::new(
                FrameFlags::from_bits(extra_flags),
                seq,
                now_us(),
                payload.clone(),
            )
            .encode_packet(TransportKind::Udp)?
        }
    };
    udp_socket.send_to(&wire_bytes, target).await?;
    Ok(())
}

/// Polls `adb devices` periodically and sets up `adb reverse tcp:<ctrl>` & `tcp:<media>`
/// automatically when an authorized Android tablet is plugged in over USB.
async fn adb_monitor_loop(state: SharedHostState, control_port: u16, media_port: u16) {
    let mut ticker = tokio::time::interval(Duration::from_secs(3));
    loop {
        ticker.tick().await;
        let status = tokio::task::spawn_blocking(move || probe_adb(control_port, media_port))
            .await
            .unwrap_or_default();
        let mut g = state.write().await;
        g.adb_status = status;
    }
}

fn probe_adb(control_port: u16, media_port: u16) -> AdbStatusView {
    let out = match Command::new("adb").arg("devices").output() {
        Ok(o) => o,
        Err(_) => {
            return AdbStatusView {
                available: false,
                state: "adb-missing".to_string(),
                device_serial: None,
                reverse_active: false,
                detail: "adb binary not installed".to_string(),
            };
        }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let serial = parts[0].to_string();
            let dev_state = parts[1];
            if dev_state == "device" {
                let r1 = Command::new("adb")
                    .args([
                        "-s",
                        &serial,
                        "reverse",
                        &format!("tcp:{control_port}"),
                        &format!("tcp:{control_port}"),
                    ])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                let r2 = Command::new("adb")
                    .args([
                        "-s",
                        &serial,
                        "reverse",
                        &format!("tcp:{media_port}"),
                        &format!("tcp:{media_port}"),
                    ])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                return AdbStatusView {
                    available: true,
                    state: "connected".to_string(),
                    device_serial: Some(serial),
                    reverse_active: r1 && r2,
                    detail: if r1 && r2 {
                        "USB ADB reverse tunnel active".to_string()
                    } else {
                        "USB device connected; adb reverse failed".to_string()
                    },
                };
            } else {
                return AdbStatusView {
                    available: true,
                    state: dev_state.to_string(),
                    device_serial: Some(serial),
                    reverse_active: false,
                    detail: format!("Android device state: {dev_state}"),
                };
            }
        }
    }

    AdbStatusView {
        available: true,
        state: "no-device".to_string(),
        device_serial: None,
        reverse_active: false,
        detail: "No Android tablet detected over USB".to_string(),
    }
}

struct MdnsGuard(std::process::Child);

impl Drop for MdnsGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_mdns_advertiser(
    host_name: &str,
    host_id: &str,
    os_slug: &str,
    control_port: u16,
    media_port: u16,
) -> Option<MdnsGuard> {
    use std::process::Stdio;
    let t_host = format!("host={host_name}");
    let t_os = format!("os={os_slug}");
    let t_id = format!("id={host_id}");
    let t_port = format!("port={control_port}");
    let t_udp = format!("udp={media_port}");

    if cfg!(target_os = "macos") {
        Command::new("dns-sd")
            .args([
                "-R",
                host_name,
                "_screenlink._tcp",
                "local",
                &control_port.to_string(),
                "v=1",
                &t_host,
                &t_os,
                &t_id,
                &t_port,
                &t_udp,
                "codecs=h264",
                "pin=1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()
            .map(MdnsGuard)
    } else if cfg!(target_os = "linux") {
        Command::new("avahi-publish-service")
            .args([
                host_name,
                "_screenlink._tcp",
                &control_port.to_string(),
                "v=1",
                &t_host,
                &t_os,
                &t_id,
                &t_port,
                &t_udp,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()
            .map(MdnsGuard)
    } else {
        None
    }
}

#[allow(dead_code)]
fn _keep_imports_used() -> (AtomicU32, AtomicU64, ClipboardMimeType, ClipboardSyncPayload) {
    (
        AtomicU32::new(0),
        AtomicU64::new(0),
        ClipboardMimeType::TextPlainUtf8,
        ClipboardSyncPayload {
            mime_type: ClipboardMimeType::TextPlainUtf8,
            seq: 0,
            text: String::new(),
        },
    )
}
