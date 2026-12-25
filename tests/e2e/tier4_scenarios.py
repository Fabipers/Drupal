"""Tier 4 — Real-World Application Scenarios (10 end-user workloads: T4-01..T4-10).

Simulates complete real-world ScreenLink user workflows with quantitative
latency, Annex-B NALU, stability, security, Android APK, and packaging gates.
"""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import statistics
import struct
import subprocess
import threading
import time

from .lib import harness, protocol, ws_client
from .lib.harness import E2EFailure, TestContext, TestRegistry


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise E2EFailure(msg)


def register_tier4(reg: TestRegistry) -> None:
    # ------------------------------------------------------------------
    # T4-01: Zero-Lag USB Wired Extended Display Session
    # ------------------------------------------------------------------
    @reg.register(
        "T4-01",
        "Zero-Lag USB Wired Extended Display Session (>=30 frames, median RTT <10ms)",
        tier=4,
        features=("CONN-01", "DISP-01", "DISP-03", "HOST-04", "PROTO-01", "PROTO-03", "PROTO-05"),
        mode="LIVE_HOST",
    )
    def test_t4_01_usb_wired_zero_lag_session(ctx: TestContext) -> None:
        with ctx.start_host(pin="410101", usb_only=True, display="xvfb") as host:
            with host.client(timeout=6.0) as c:
                c.hello()
                _assert(c.authenticate_pin("410101").status == 0, "USB auth failed")
                c.open_tcp_media()
                ack = c.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280, height=720, fps=60, display_mode=0, transport_mode=0
                    )
                )
                _assert(ack.status == 0, f"EXTEND config failed: {ack}")
                protocol.assert_genuine_encoder_name(ack.encoder_name)

                frames: list[protocol.ReassembledFrame] = []
                video_configs: list[protocol.VideoConfigMsg] = []
                rtts_us: list[int] = []
                stop_ev = threading.Event()

                def _mutate_and_ping() -> None:
                    colors = ("#113355", "#553311", "#226633", "#662244", "#334466", "#446622")
                    for i in range(12):
                        if stop_ev.is_set():
                            break
                        if ctx.xvfb.is_available():
                            ctx.xvfb.mutate_screen(colors[i % len(colors)])
                        try:
                            _p, rtt_us, _ = c.ping(ping_id=i + 1)
                            rtts_us.append(rtt_us)
                        except Exception:  # noqa: BLE001
                            break
                        time.sleep(0.12)

                th = threading.Thread(target=_mutate_and_ping, daemon=True)
                th.start()
                try:
                    deadline = time.monotonic() + 10.0
                    while len(frames) < 30 and time.monotonic() < deadline:
                        try:
                            wf, msg = c.recv_media_msg(timeout=0.5, use_udp=False)
                        except TimeoutError:
                            continue
                        if wf.header.msg_type == protocol.MsgType.VIDEO_CONFIG:
                            video_configs.append(msg)
                        elif wf.header.msg_type == protocol.MsgType.VIDEO_FRAME:
                            frames.append(
                                protocol.ReassembledFrame(
                                    msg.frame_id,
                                    msg.capture_pts_us,
                                    msg.encode_us,
                                    bool(wf.header.flags & protocol.FLAG_KEYFRAME),
                                    msg.frag_count,
                                    msg.nalu_bytes,
                                )
                            )
                finally:
                    stop_ev.set()
                    th.join(timeout=3.0)

                _assert(len(video_configs) >= 1, "Missing VIDEO_CONFIG SPS/PPS")
                protocol.verify_h264_sps_pps(video_configs[0].annex_b_config)
                _assert(len(frames) >= 30, f"Expected >= 30 H.264 frames, received {len(frames)}")
                idrs = [f for f in frames if f.is_keyframe]
                _assert(len(idrs) >= 1, "Expected >= 1 IDR keyframe")
                protocol.verify_h264_idr(idrs[0].nalu_bytes, min_idr_bytes=16)
                for fr in frames[:30]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)
                _assert(any(f.encode_us > 0 for f in frames), "Reported encode_us was 0 for every frame")
                distinct_payloads = {f.nalu_bytes for f in frames}
                _assert(len(distinct_payloads) >= 2, "Expected distinct encoded frames across screen mutations")

                _assert(len(rtts_us) >= 5, "Expected >= 5 PING/PONG RTT samples")
                median_rtt_us = statistics.median(rtts_us)
                ctx.metric("median_rtt_us", round(median_rtt_us, 1))
                ctx.metric("frames_received", len(frames))
                _assert(median_rtt_us < 10_000, f"Median loopback RTT {median_rtt_us}us >= 10ms")

                c.send_disconnect(0)

    # ------------------------------------------------------------------
    # T4-02: Wi-Fi LAN Encrypted UDP Multimedia Session w/ Loss Recovery & ABR
    # ------------------------------------------------------------------
    @reg.register(
        "T4-02",
        "Wi-Fi LAN AEAD UDP multimedia session with loss recovery & ABR",
        tier=4,
        features=("CONN-03", "CONN-04", "PROTO-02", "PROTO-04", "PROTO-05", "DISP-03", "AUDIO-01"),
        mode="LIVE_HOST",
    )
    def test_t4_02_wifi_encrypted_udp_multimedia(ctx: TestContext) -> None:
        caps = int(
            protocol.CapsFlags.H264
            | protocol.CapsFlags.OPUS
            | protocol.CapsFlags.PCM
            | protocol.CapsFlags.UDP_MEDIA
            | protocol.CapsFlags.AEAD
        )
        with ctx.start_host(pin=None, usb_only=False, bind="0.0.0.0") as host:
            qr_info = protocol.parse_qr_uri(str(host.api().get_status()["qr_uri"]))
            with host.client() as c:
                c.hello(protocol.HelloMsg(caps_flags=caps))
                _assert(c.authenticate_pin(qr_info.pin, enable_aead=True).status == 0, "QR PIN AEAD auth failed")
                udp_port = c.open_udp_media()
                ack = c.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280,
                        height=720,
                        fps=30,
                        bitrate_kbps=16_000,
                        audio_codec=2,
                        transport_mode=1,
                        client_udp_port=udp_port,
                    )
                )
                _assert(ack.status == 0, f"Wi-Fi UDP config failed: {ack}")
                s1 = c.collect_video_stream(
                    min_frames=5,
                    timeout=8.0,
                    use_udp=True,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                for fr in s1["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)

                # Simulate packet loss -> IDR_REQUEST <= 500ms
                t0 = time.monotonic()
                c.send_idr_request(s1["frames"][-1].frame_id, reason=1)
                s_idr = c.collect_video_stream(
                    min_frames=1,
                    timeout=0.8,
                    use_udp=True,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                idr_ms = (time.monotonic() - t0) * 1000.0
                ctx.metric("udp_idr_recovery_ms", round(idr_ms, 2))
                _assert(idr_ms <= 500.0, f"Post-loss UDP IDR took {idr_ms:.1f}ms (>500ms)")
                protocol.verify_h264_idr([f for f in s_idr["frames"] if f.is_keyframe][0].nalu_bytes)

                # ABR congestion -> recovery sequence
                c.send_bitrate_adapt(12_000, 20, 5_000, 22_000)
                for _ in range(4):
                    c.send_bitrate_adapt(14_000, 0, 2_500, 4_000)
                s2 = c.collect_video_stream(
                    min_frames=2,
                    timeout=6.0,
                    use_udp=True,
                    require_idr=False,
                    mutate_fn=ctx.screen_mutator(),
                )
                for fr in s2["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)

    # ------------------------------------------------------------------
    # T4-03: Interactive Productivity & Drawing Workload
    # ------------------------------------------------------------------
    @reg.register(
        "T4-03",
        "Interactive productivity & drawing (Touch+Stylus+Trackpad+ES Keys+Clipboard)",
        tier=4,
        features=("INPUT-01", "INPUT-02", "INPUT-03", "INPUT-04", "INPUT-05"),
        mode="LIVE_HOST",
    )
    def test_t4_03_interactive_productivity_drawing(ctx: TestContext) -> None:
        with ctx.start_host(pin="430303") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("430303").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")

                video_frames = 0
                stop_ev = threading.Event()

                def _drain() -> None:
                    nonlocal video_frames
                    while not stop_ev.is_set():
                        try:
                            wf, _ = c.recv_media_msg(timeout=0.2, use_udp=False)
                            if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME:
                                video_frames += 1
                        except TimeoutError:
                            continue
                        except Exception:  # noqa: BLE001
                            break

                mutator = ctx.screen_mutator()
                th = threading.Thread(target=_drain, daemon=True)
                th.start()
                try:
                    if mutator is not None:
                        mutator(1)
                    # 1. Multi-touch tap/drag/pinch
                    c.send_msg(protocol.InputTouchMsg((protocol.TouchPointer(1, 0, 10000, 10000, 32000),)))
                    c.send_msg(protocol.InputTouchMsg((protocol.TouchPointer(1, 1, 20000, 20000, 32000),)))
                    c.send_msg(protocol.InputTouchMsg((protocol.TouchPointer(1, 2, 20000, 20000, 0),)))
                    # 2. Relative trackpad sweep + scroll
                    for _ in range(10):
                        c.send_msg(protocol.InputMouseMoveMsg(1, 12, -8))
                    c.send_msg(protocol.InputMouseScrollMsg(0, -180, 32768, 32768))
                    if mutator is not None:
                        mutator(2)
                    # 3. Stylus hover -> pressure ramp 0..65535 -> tilt -45..+45 -> barrel -> eraser -> exit
                    c.send_msg(protocol.InputStylusMsg(0, 0, 30000, 30000, 0, 0, 0, 0))
                    for i in range(10):
                        press = int((i / 9) * 65535)
                        tilt = -45 + i * 10
                        c.send_msg(protocol.InputStylusMsg(1 if i == 0 else 2, 0x02 if i == 5 else 0, 30000 + i * 500, 30000, press, tilt, -tilt, 9000))
                    c.send_msg(protocol.InputStylusMsg(3, 0, 34500, 30000, 0, 0, 0, 0))
                    c.send_msg(protocol.InputStylusMsg(1, 0x01, 34500, 30000, 32768, 0, 0, 0))
                    c.send_msg(protocol.InputStylusMsg(3, 0x01, 34500, 30000, 0, 0, 0, 0))
                    c.send_msg(protocol.InputStylusMsg(4, 0, 34500, 30000, 0, 0, 0, 0))
                    if mutator is not None:
                        mutator(3)
                    # 4. Spanish keyboard typing + Ctrl+C / Cmd+C (USB HID Boot Keyboard bitmask)
                    for ch in "¡Diseño rápido ñandú!":
                        c.send_msg(protocol.InputKeyMsg(0x04, 1, 0, ch))
                        c.send_msg(protocol.InputKeyMsg(0x04, 0, 0, ""))
                    c.send_msg(protocol.InputKeyMsg(0x06, 1, int(protocol.HidModifiers.LEFT_CTRL), "c"))  # Ctrl+C
                    c.send_msg(protocol.InputKeyMsg(0x06, 0, 0x00, ""))
                    c.send_msg(protocol.InputKeyMsg(0x06, 1, int(protocol.HidModifiers.LEFT_META), "c"))  # Cmd+C
                    c.send_msg(protocol.InputKeyMsg(0x06, 0, 0x00, ""))
                    # 5. Bidirectional clipboard sync
                    c.send_msg(protocol.ClipboardSyncMsg(1, 1, "¡Diseño rápido ñandú!"))
                    c.send_msg(protocol.ClipboardSyncMsg(1, 2, "¡Diseño rápido ñandú!"))

                    rtts: list[int] = []
                    for pid in range(1, 6):
                        if mutator is not None:
                            mutator(3 + pid)
                        _p, rtt_us, _ = c.ping(ping_id=pid)
                        rtts.append(rtt_us)
                        time.sleep(0.12)
                finally:
                    stop_ev.set()
                    th.join(timeout=2.0)

                _assert(max(rtts) < 25_000, f"Control RTT exceeded 25ms during drawing workload: {rtts}")
                _assert(video_frames >= 5, f"Video stream stalled during input burst (frames={video_frames})")

    # ------------------------------------------------------------------
    # T4-04: Live Host Web Dashboard Operator Control Workflow
    # ------------------------------------------------------------------
    @reg.register(
        "T4-04",
        "Full Dashboard operator lifecycle (SPA, /api/status, /ws, config, PIN, disconnect)",
        tier=4,
        features=("HOST-01", "CONN-01", "CONN-04", "DISP-01", "DISP-02", "DISP-03", "AUDIO-01", "HUD-02", "I18N-01"),
        mode="LIVE_HOST",
    )
    def test_t4_04_dashboard_operator_workflow(ctx: TestContext) -> None:
        with ctx.start_host(pin="440404") as host:
            api = host.api()
            dash = api.get_dashboard()
            _assert(dash.status == 200 and "<html" in dash.text.lower(), "GET / SPA failed")
            st0 = api.get_status()
            missing = ws_client.REQUIRED_STATUS_KEYS - set(st0.keys())
            _assert(not missing, f"/api/status missing keys: {missing}")
            protocol.parse_qr_uri(str(st0["qr_uri"]))

            with host.ws(timeout=6.0) as ws, host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("440404").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")

                ws_frames = ws.collect_json(count=3, timeout=6.0)
                _assert(len(ws_frames) >= 3, "Expected >= 3 live /ws telemetry updates")

                _assert(
                    api.update_config({"quality_preset": "balanced", "fps": 60, "audio_enabled": False}).status == 200,
                    "POST /api/config failed",
                )
                rot = api.rotate_pin()
                _assert(rot.status == 200 and rot.json_data.get("pin") != "440404", "PIN rotate failed")

                disc = api.disconnect_session()
                _assert(disc.status == 200, "POST /api/session/disconnect failed")

                # Verify active client disconnected within <= 1.0s
                closed = False
                dl = time.monotonic() + 1.0
                while time.monotonic() < dl:
                    try:
                        wf, _ = c.recv_msg(timeout=0.25)
                        if wf.header.msg_type == protocol.MsgType.DISCONNECT:
                            closed = True
                            break
                    except (protocol.ConnectionClosedError, OSError):
                        closed = True
                        break
                    except TimeoutError:
                        continue
                _assert(closed, "Client was not disconnected within 1.0s")

            _assert(host.api().get_status().get("active_session") is None, "active_session not null after disconnect")

    # ------------------------------------------------------------------
    # T4-05: Multi-Host Switching & Transient Drop Recovery (MacBook <-> PC)
    # ------------------------------------------------------------------
    @reg.register(
        "T4-05",
        "Dual-host 1-tap token switch (Host A -> Host B <=2s) & transient drop recovery",
        tier=4,
        features=("CONN-05", "CONN-06"),
        mode="LIVE_HOST",
    )
    def test_t4_05_multi_host_switching(ctx: TestContext) -> None:
        with ctx.start_host(pin="450111") as host_a, ctx.start_host(pin="450222") as host_b:
            # Pair client with both hosts and store their session_tokens
            with host_a.client() as ca:
                ca.hello(protocol.HelloMsg(device_name="DualHostTablet"))
                auth_a = ca.authenticate_pin("450111")
                _assert(auth_a.status == 0, "Host A initial pair failed")
                token_a = auth_a.session_token
            with host_b.client() as cb:
                cb.hello(protocol.HelloMsg(device_name="DualHostTablet"))
                auth_b = cb.authenticate_pin("450222")
                _assert(auth_b.status == 0, "Host B initial pair failed")
                token_b = auth_b.session_token

            # Stream from Host A -> disconnect cleanly -> 1-tap switch to Host B <= 2.0s
            with host_a.client() as ca2:
                ca2.hello()
                _assert(ca2.authenticate_token(token_a).status == 0, "Host A token auth failed")
                ca2.open_tcp_media()
                _assert(ca2.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Host A config failed")
                ca2.collect_video_stream(
                    min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                t_switch = time.monotonic()
                ca2.send_disconnect(0)

            with host_b.client() as cb2:
                cb2.hello()
                _assert(cb2.authenticate_token(token_b).status == 0, "Host B token switch failed")
                cb2.open_tcp_media()
                _assert(cb2.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Host B config failed")
                cb2.collect_video_stream(
                    min_frames=1,
                    timeout=4.0,
                    use_udp=False,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                switch_sec = time.monotonic() - t_switch
                ctx.metric("host_switch_sec", round(switch_sec, 3))
                _assert(switch_sec <= 2.0, f"Host A->B switch took {switch_sec:.2f}s (> 2.0s)")
                # Simulate transient drop on Host B
                cb2.abrupt_reset()

            time.sleep(1.5)
            t_rec = time.monotonic()
            with host_b.client() as cb3:
                cb3.hello()
                _assert(cb3.authenticate_token(token_b).status == 0, "Host B post-drop token reconnect failed")
                cb3.open_tcp_media()
                _assert(cb3.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Host B post-drop config failed")
                cb3.send_idr_request(0, reason=2)
                s_rec = cb3.collect_video_stream(
                    min_frames=1,
                    timeout=2.0,
                    use_udp=False,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                rec_sec = time.monotonic() - t_rec
                ctx.metric("host_b_reconnect_sec", round(rec_sec, 3))
                _assert(rec_sec <= 1.5, f"Host B reconnect took {rec_sec:.2f}s (> 1.5s)")
                protocol.verify_h264_idr([f for f in s_rec["frames"] if f.is_keyframe][0].nalu_bytes)

    # ------------------------------------------------------------------
    # T4-06: Security Hardening & Rogue LAN Client Attack Workflow
    # ------------------------------------------------------------------
    @reg.register(
        "T4-06",
        "Rogue LAN attack suite blocked while legitimate AEAD client streams uninterrupted",
        tier=4,
        features=("PROTO-01", "PROTO-04", "CONN-04", "SEC-01"),
        mode="LIVE_HOST",
    )
    def test_t4_06_rogue_client_attack_workflow(ctx: TestContext) -> None:
        caps = int(protocol.CapsFlags.H264 | protocol.CapsFlags.AEAD)
        with ctx.start_host(pin="460606") as host:
            legit = host.client()
            legit.connect()
            try:
                legit.hello(protocol.HelloMsg(caps_flags=caps, device_name="LegitTablet"))
                _assert(legit.authenticate_pin("460606", enable_aead=True).status == 0, "Legit auth failed")
                legit.open_tcp_media()
                _assert(legit.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Legit config failed")

                legit_frames = 0
                legit_err: list[Exception] = []
                stop_ev = threading.Event()

                def _keep_streaming() -> None:
                    nonlocal legit_frames
                    while not stop_ev.is_set():
                        try:
                            wf, _ = legit.recv_media_msg(timeout=0.3, use_udp=False)
                            if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME:
                                legit_frames += 1
                        except TimeoutError:
                            continue
                        except Exception as exc:  # noqa: BLE001
                            if not stop_ev.is_set():
                                legit_err.append(exc)
                            break

                mutator = ctx.screen_mutator()
                th = threading.Thread(target=_keep_streaming, daemon=True)
                th.start()
                try:
                    if mutator is not None:
                        mutator(1)
                    # Rogue vector 1: bad magic
                    with host.client(timeout=2.0) as r1:
                        r1.send_raw_bytes(b"\xDE\xAD" + b"\x00" * 22)
                    # Rogue vector 2: oversized >8 MiB video header
                    with host.client(timeout=2.0) as r2:
                        r2.send_raw_bytes(
                            struct.pack(
                                protocol.HEADER_FMT,
                                protocol.MAGIC,
                                1,
                                int(protocol.MsgType.VIDEO_FRAME),
                                0,
                                protocol.CH_VIDEO,
                                0,
                                1,
                                protocol.monotonic_us(),
                                protocol.MAX_VIDEO_FRAME + 100,
                            )
                        )
                    if mutator is not None:
                        mutator(2)
                    # Rogue vector 3: unauthenticated INPUT_KEY
                    with host.client(timeout=2.0) as r3:
                        r3.hello()
                        r3.send_msg(protocol.InputKeyMsg(0x04, 1, 0, "x"), encrypt=False)
                    # Rogue vector 4: 6 rapid bad PINs -> RATE_LIMITED (2)
                    statuses: list[int] = []
                    for i in range(6):
                        if mutator is not None and i % 2 == 0:
                            mutator(3 + i)
                        with host.client(timeout=2.0) as r4:
                            r4.hello()
                            statuses.append(r4.authenticate_pin(f"99999{i}").status)
                    _assert(2 in statuses, f"Expected RATE_LIMITED (2) in rogue brute-force: {statuses}")

                    # Legitimate client must still pass encrypted PING with 0 disconnects
                    if mutator is not None:
                        mutator(10)
                        time.sleep(0.1)
                    pong, _, _ = legit.ping(ping_id=406)
                    _assert(pong.ping_id == 406, "Legitimate client disrupted by rogue attacks")
                finally:
                    stop_ev.set()
                    th.join(timeout=2.0)

                _assert(not legit_err, f"Legitimate stream errored during attack: {legit_err}")
                _assert(legit_frames >= 3, f"Legitimate client received only {legit_frames} frames during attack")
            finally:
                legit.close()

    # ------------------------------------------------------------------
    # T4-07: Full Android Tablet Deliverable Build, Unit Test & APK Integrity
    # ------------------------------------------------------------------
    @reg.register(
        "T4-07",
        "Full Android Gradle testDebugUnitTest + assembleDebug + aapt2 APK integrity",
        tier=4,
        features=(
            "CONN-02",
            "CONN-03",
            "CONN-05",
            "DISP-05",
            "DISP-06",
            "MEDIA-01",
            "AUDIO-01",
            "INPUT-03",
            "HUD-01",
            "HUD-02",
            "HUD-03",
            "PERF-01",
        ),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t4_07_full_android_deliverable(ctx: TestContext) -> None:
        res = ctx.android.ensure_verified_build()
        _assert(res.junit.failures == 0 and res.junit.errors == 0 and res.junit.skipped == 0, "Non-clean JUnit result")
        _assert(res.junit.total >= 15, f"Expected >= 15 passing Android unit tests, found {res.junit.total}")
        ctx.metric("android_unit_tests", res.junit.total)
        ctx.metric("apk_size_bytes", res.apk_size)

        badging = ctx.android.inspect_apk(res.apk_path)
        _assert(badging.size_bytes > 1_000_000, f"APK size {badging.size_bytes}B <= 1 MB")
        _assert(badging.package_name == "com.screenlink.tablet", f"Bad APK package: {badging.package_name}")
        _assert(badging.min_sdk == 26, f"Expected minSdk=26, got {badging.min_sdk}")
        _assert(badging.target_sdk == 35, f"Expected targetSdk=35, got {badging.target_sdk}")
        for perm in (
            "android.permission.INTERNET",
            "android.permission.ACCESS_WIFI_STATE",
            "android.permission.CHANGE_WIFI_MULTICAST_STATE",
            "android.permission.CAMERA",
        ):
            _assert(perm in badging.permissions, f"APK missing required permission {perm}")
        _assert(len(badging.launchable_activities) >= 1, "APK has no launchable activity")

        configs = ctx.android.dump_apk_configurations(res.apk_path)
        _assert(any(c == "es" or c.startswith("es-") for c in configs), f"APK missing Spanish locale: {configs}")

        entries = ctx.android.list_apk_entries(res.apk_path)
        _assert(any(e.startswith("classes") and e.endswith(".dex") for e in entries), "APK missing classes.dex")
        _assert("AndroidManifest.xml" in entries and "resources.arsc" in entries, "APK missing manifest/resources")

    # ------------------------------------------------------------------
    # T4-08: Cross-Platform Packaging, Preflight & Bilingual Documentation Audit
    # ------------------------------------------------------------------
    @reg.register(
        "T4-08",
        "Cross-platform packaging, --version/--preflight, scripts, CI & bilingual docs audit",
        tier=4,
        features=("REPO-01", "CONN-02", "HOST-01", "HOST-02", "HOST-03", "HOST-04", "I18N-01", "PKG-01"),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t4_08_cross_platform_packaging_audit(ctx: TestContext) -> None:
        # 1. Clean repo & archive tag
        tag = subprocess.run(
            ["git", "tag", "-l", "archive/drupal-2018"],
            cwd=str(ctx.repo_root),
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        _assert(tag.returncode == 0 and tag.stdout.strip() == "archive/drupal-2018", "Missing archive/drupal-2018 tag")
        _assert(not (ctx.repo_root / "composer.json").exists(), "Legacy composer.json still present")
        _assert((ctx.repo_root / ".gitignore").is_file(), "Missing .gitignore")

        # 2. Host binary --version & --preflight
        binary = ctx.resolve_host_bin()
        v = harness.run_host_oneshot(
            binary, ["--version"], timeout=min(15.0, ctx.remaining_timeout())
        )
        _assert(v.returncode == 0 and re.search(r"\d+\.\d+\.\d+", v.stdout), f"Bad --version: {v.stdout!r}")
        pf = harness.run_host_oneshot(
            binary, ["--preflight"], timeout=min(15.0, ctx.remaining_timeout())
        )
        _assert(pf.returncode == 0, f"--preflight failed: {pf.stderr}")
        parsed = json.loads(pf.stdout)
        items = parsed if isinstance(parsed, list) else parsed.get("items") or parsed.get("preflight", [])
        _assert(isinstance(items, list) and len(items) >= 1, "--preflight empty")

        # 3. All 4 OS scripts
        harness.check_shell_script(ctx.repo_root / "scripts" / "install-macos.sh", [r"LaunchAgent|plist", r"adb"])
        harness.check_shell_script(ctx.repo_root / "scripts" / "install-linux.sh", [r"uinput", r"systemd"])
        harness.check_powershell_script(ctx.repo_root / "scripts" / "install-windows-vdd.ps1", [r"Virtual-Display-Driver|IddCx|vdd"])
        harness.check_powershell_script(ctx.repo_root / "scripts" / "setup-windows-firewall.ps1", [r"19800", r"19801", r"5353"])

        # 4. Both GitHub Actions workflows
        harness.check_workflow_yaml(ctx.repo_root / ".github" / "workflows" / "ci.yml", [r"ubuntu", r"macos", r"windows"])
        harness.check_workflow_yaml(ctx.repo_root / ".github" / "workflows" / "release.yml", [r"SHA256SUMS", r"apk"])

        # 5. Bilingual README + all 4 SETUP guides + ARCHITECTURE.md
        harness.check_bilingual_doc(ctx.repo_root / "README.md", min_bytes=500)
        for doc in ("SETUP_MACOS.md", "SETUP_WINDOWS.md", "SETUP_LINUX.md", "SETUP_ANDROID.md"):
            harness.check_bilingual_doc(ctx.repo_root / "docs" / doc, min_bytes=300)
        _assert((ctx.repo_root / "docs" / "ARCHITECTURE.md").is_file(), "Missing docs/ARCHITECTURE.md")

    # ------------------------------------------------------------------
    # T4-09: Sustained 12s Multimedia Stability, Freeze/Unfreeze & Orientation
    # ------------------------------------------------------------------
    @reg.register(
        "T4-09",
        "Sustained 12s multimedia stream, p95 RTT <15ms, Freeze/Unfreeze & rotation",
        tier=4,
        features=("PROTO-03", "PROTO-05", "DISP-02", "DISP-04", "HUD-02", "HUD-03"),
        mode="LIVE_HOST",
    )
    def test_t4_09_sustained_12s_freeze_and_orientation(ctx: TestContext) -> None:
        with ctx.start_host(pin="490909") as host:
            with host.client(timeout=6.0) as c:
                c.hello()
                _assert(c.authenticate_pin("490909").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")

                valid_frames = 0
                frozen = threading.Event()
                idr_event = threading.Event()
                stop_ev = threading.Event()
                media_err: list[Exception] = []

                def _media_loop() -> None:
                    nonlocal valid_frames
                    while not stop_ev.is_set():
                        try:
                            wf, msg = c.recv_media_msg(timeout=0.3, use_udp=False)
                            if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME:
                                if not frozen.is_set():
                                    protocol.verify_h264_access_unit(msg.nalu_bytes)
                                    valid_frames += 1
                                    if wf.header.flags & protocol.FLAG_KEYFRAME:
                                        idr_event.set()
                        except TimeoutError:
                            continue
                        except Exception as exc:  # noqa: BLE001
                            if not stop_ev.is_set():
                                media_err.append(exc)
                            break

                th = threading.Thread(target=_media_loop, daemon=True)
                th.start()
                try:
                    t_start = time.monotonic()
                    rtts_us: list[int] = []
                    ping_id = 0
                    did_freeze = False
                    did_unfreeze = False
                    did_rotate = False

                    while time.monotonic() - t_start < 12.0:
                        elapsed = time.monotonic() - t_start
                        ping_id += 1
                        if ping_id % 2 == 1:
                            c.send_heartbeat()
                        _p, rtt_us, _ = c.ping(ping_id=ping_id)
                        rtts_us.append(rtt_us)

                        if ctx.xvfb.is_available() and not frozen.is_set() and ping_id % 3 == 0:
                            ctx.xvfb.mutate_screen(f"#{(ping_id * 2) % 9}2{(ping_id * 5) % 9}466")

                        # t=4s: Freeze Frame for 3s while keeping HEARTBEAT alive
                        if not did_freeze and elapsed >= 4.0:
                            did_freeze = True
                            frozen.set()
                        # t=7s: Unfreeze -> send IDR_REQUEST & verify <=500ms IDR
                        if did_freeze and not did_unfreeze and elapsed >= 7.0:
                            did_unfreeze = True
                            idr_event.clear()
                            frozen.clear()
                            t_unf = time.monotonic()
                            c.send_idr_request(0, reason=2)
                            _assert(idr_event.wait(timeout=0.5), "Unfreeze IDR did not arrive within 500ms")
                            ctx.metric("unfreeze_idr_ms", round((time.monotonic() - t_unf) * 1000.0, 2))
                        # t=8.5s: Orientation switch landscape -> portrait -> landscape
                        if not did_rotate and elapsed >= 8.5:
                            did_rotate = True
                            a1 = c.configure_display(protocol.DisplayConfigReqMsg(720, 1280, 30, rotation=1))
                            _assert(a1.status == 0, f"Portrait rotation failed: {a1}")
                            a2 = c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30, rotation=0))
                            _assert(a2.status == 0, f"Landscape restore failed: {a2}")

                        time.sleep(0.45)
                finally:
                    stop_ev.set()
                    th.join(timeout=2.0)

                _assert(not media_err, f"Media loop error during 12s run: {media_err}")
                _assert(valid_frames >= 20, f"Expected >= 20 valid Annex-B frames in 12s, got {valid_frames}")
                sorted_rtts = sorted(rtts_us)
                p95_idx = max(0, int(len(sorted_rtts) * 0.95) - 1)
                p95_us = sorted_rtts[p95_idx]
                ctx.metric("p95_rtt_us", p95_us)
                ctx.metric("valid_frames_12s", valid_frames)
                _assert(p95_us < 15_000, f"p95 localhost RTT {p95_us}us >= 15ms")

    # ------------------------------------------------------------------
    # T4-10: Multi-Monitor Negative-Space + Abrupt Disconnect + Crash-Safe Teardown
    # ------------------------------------------------------------------
    @reg.register(
        "T4-10",
        "Extreme coords + held Ctrl+Shift+Alt+X abrupt RST + Client 2 recovery + SIGTERM <=3s",
        tier=4,
        features=("CONN-06", "DISP-01", "INPUT-01", "INPUT-04"),
        mode="LIVE_HOST",
    )
    def test_t4_10_negative_space_abrupt_teardown(ctx: TestContext) -> None:
        host = ctx.start_host(pin="501010")
        host.start()
        try:
            assert host.proc is not None and host.pgid is not None
            pgid = host.pgid

            # Client 1: corner inputs + hold Ctrl+Shift+Alt+'x' -> TCP RST
            c1 = host.client()
            c1.connect()
            c1.hello()
            _assert(c1.authenticate_pin("501010").status == 0, "Client 1 auth failed")
            c1.open_tcp_media()
            _assert(c1.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Client 1 config failed")
            c1.send_msg(protocol.InputMouseMoveMsg(0, 0, 0))
            c1.send_msg(protocol.InputMouseMoveMsg(0, 65535, 65535))
            m_ctrl = int(protocol.HidModifiers.LEFT_CTRL)
            m_ctrl_shift = int(protocol.HidModifiers.LEFT_CTRL | protocol.HidModifiers.LEFT_SHIFT)
            m_ctrl_shift_alt = int(
                protocol.HidModifiers.LEFT_CTRL
                | protocol.HidModifiers.LEFT_SHIFT
                | protocol.HidModifiers.LEFT_ALT
            )
            c1.send_msg(protocol.InputKeyMsg(0xE0, 1, m_ctrl, ""))
            c1.send_msg(protocol.InputKeyMsg(0xE1, 1, m_ctrl_shift, ""))
            c1.send_msg(protocol.InputKeyMsg(0xE2, 1, m_ctrl_shift_alt, ""))
            c1.send_msg(protocol.InputKeyMsg(0x1B, 1, m_ctrl_shift_alt, "x"))
            time.sleep(0.05)
            c1.abrupt_reset()

            # Wait 1s -> Client 2 connects & streams cleanly -> SIGTERM host mid-stream
            time.sleep(1.0)
            c2 = host.client()
            c2.connect()
            try:
                c2.hello()
                _assert(c2.authenticate_pin("501010").status == 0, "Client 2 auth failed")
                c2.open_tcp_media()
                _assert(c2.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Client 2 config failed")
                s2 = c2.collect_video_stream(
                    min_frames=3,
                    timeout=6.0,
                    use_udp=False,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                protocol.verify_h264_idr([f for f in s2["frames"] if f.is_keyframe][0].nalu_bytes)

                t0 = time.monotonic()
                os.killpg(pgid, signal.SIGTERM)
                host.proc.wait(timeout=3.0)
                elapsed = time.monotonic() - t0
                ctx.metric("sigterm_teardown_sec", round(elapsed, 3))
                _assert(elapsed <= 3.0, f"SIGTERM teardown took {elapsed:.2f}s (>3.0s)")
            finally:
                c2.close()

            time.sleep(0.15)
            survivors = harness.get_pgid_pids(pgid)
            _assert(not survivors, f"Orphan PIDs remained after SIGTERM: {survivors}")

            for p in (host.ports.control_port, host.actual_ui_port):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("127.0.0.1", p))
                except OSError as exc:
                    raise E2EFailure(f"Port {p} not released after SIGTERM: {exc}") from exc
                finally:
                    s.close()
        finally:
            host.stop()
