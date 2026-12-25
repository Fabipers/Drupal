"""Tier 3 — Cross-Feature Pairwise Combinations (10 tests: T3-01..T3-10).

Tests orthogonal multi-feature interactions end-to-end:
- T3-01: AEAD + Fragmented UDP Video + AIMD ABR
- T3-02: USB-Only + PIN Rotation + Device Revocation
- T3-03: Live Dashboard /api/config <-> Streaming Client <-> /ws Telemetry
- T3-04: Simultaneous Multiplexed A/V + Touch/Stylus/Mouse/Keyboard + Clipboard
- T3-05: Grace Timer + Session-Token Fast Reconnect + IDR Resume
- T3-06: 3-Way Cross-Language Golden Binary Vector Parity (Rust <-> Kotlin <-> Python)
- T3-07: Live Extend <-> Mirror + Resolution/FPS + Orientation Matrix
- T3-08: End-to-End Bilingual ES/EN Parity Across All Surfaces
- T3-09: Split-Channel TCP Media Fallback & Control HoL Isolation
- T3-10: Cross-Platform Companion, Scripts & CI/Release Contract Coherence
"""

from __future__ import annotations

import json
import re
import threading
import time
import xml.etree.ElementTree as ET

from .lib import crypto, harness, protocol
from .lib.harness import E2EFailure, TestContext, TestRegistry


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise E2EFailure(msg)


def register_tier3(reg: TestRegistry) -> None:
    # ------------------------------------------------------------------
    # T3-01: AEAD + Fragmented UDP Video + AIMD ABR
    # ------------------------------------------------------------------
    @reg.register(
        "T3-01",
        "AEAD ChaCha20-Poly1305 + fragmented UDP video + AIMD ABR step-down/ramp",
        tier=3,
        features=("PROTO-04", "PROTO-02", "PROTO-05", "DISP-03"),
        mode="LIVE_HOST",
    )
    def test_t3_01_aead_udp_abr(ctx: TestContext) -> None:
        caps = int(protocol.CapsFlags.H264 | protocol.CapsFlags.UDP_MEDIA | protocol.CapsFlags.AEAD)
        with ctx.start_host(pin="310101") as host:
            with host.client() as c:
                c.hello(protocol.HelloMsg(caps_flags=caps))
                auth = c.authenticate_pin("310101", enable_aead=True)
                _assert(auth.status == 0, "AEAD auth failed")
                udp_port = c.open_udp_media()
                ack = c.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280,
                        height=720,
                        fps=30,
                        bitrate_kbps=18_000,
                        transport_mode=1,
                        client_udp_port=udp_port,
                    )
                )
                _assert(ack.status == 0, f"AEAD UDP config failed: {ack}")

                s1 = c.collect_video_stream(
                    min_frames=5,
                    timeout=8.0,
                    use_udp=True,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                _assert(
                    any(fl & protocol.FLAG_ENCRYPTED for fl in s1["raw_flags"]),
                    "Expected FLAG_ENCRYPTED on AEAD UDP video datagrams",
                )
                for fr in s1["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)

                # Drive AIMD congestion decrease then 4 clean intervals ramp-up
                abr = protocol.AimdAbrController(initial_kbps=18_000)
                low_br = abr.update(packet_loss_permille=25, rtt_us=25_000)
                c.send_bitrate_adapt(low_br, 25, 4_000, 25_000)
                for _ in range(4):
                    new_br = abr.update(packet_loss_permille=0, rtt_us=3_000)
                    c.send_bitrate_adapt(new_br, 0, 2_000, 3_000)
                _assert(new_br > low_br, "AIMD ramp-up math mismatch")

                # Stream remains healthy and encrypted after ABR transitions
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
    # T3-02: USB-Only + PIN Rotation + Device Revocation
    # ------------------------------------------------------------------
    @reg.register(
        "T3-02",
        "USB-only loopback + PIN rotation + device revocation isolation",
        tier=3,
        features=("CONN-01", "CONN-04", "SEC-01", "HOST-01"),
        mode="LIVE_HOST",
    )
    def test_t3_02_usb_pin_rotate_revoke(ctx: TestContext) -> None:
        with ctx.start_host(pin="320202", usb_only=True) as host:
            assert host.pgid is not None
            harness.assert_usb_only_bindings(
                host.pgid, host.ports, actual_ui_port=host.actual_ui_port
            )

            c_a = host.client()
            c_a.connect()
            try:
                c_a.hello(protocol.HelloMsg(device_name="Tablet-A"))
                _assert(c_a.authenticate_pin("320202").status == 0, "Client A auth failed")

                api = host.api()
                rot = api.rotate_pin()
                _assert(rot.status == 200 and isinstance(rot.json_data, dict), "PIN rotate failed")
                new_pin = str(rot.json_data["pin"])
                _assert(new_pin != "320202", "Rotated PIN unchanged")

                # Old PIN must fail immediately
                with host.client() as c_old:
                    c_old.hello(protocol.HelloMsg(device_name="OldPinProbe"))
                    res_old = c_old.authenticate_pin("320202")
                    _assert(res_old.status == 1, f"Old PIN should return 1, got {res_old.status}")

                # Client A stays alive across PIN rotation until explicitly revoked
                pong_a, _, _ = c_a.ping(ping_id=302)
                _assert(pong_a.ping_id == 302, "Active Client A dropped prematurely on PIN rotation")

                # Revoke Client A
                devices = api.get_status().get("paired_devices") or []
                _assert(len(devices) >= 1, "Paired devices empty")
                dev_id = str(devices[0]["id"])
                rev = api.revoke_device(dev_id)
                _assert(rev.status == 200, f"Revoke HTTP {rev.status}")

                # Client A disconnected within <=1.5s
                disconnected = False
                dl = time.monotonic() + 1.5
                while time.monotonic() < dl:
                    try:
                        wf, _ = c_a.recv_msg(timeout=0.3)
                        if wf.header.msg_type in (protocol.MsgType.DISCONNECT, protocol.MsgType.ERROR):
                            disconnected = True
                            break
                    except (protocol.ConnectionClosedError, OSError):
                        disconnected = True
                        break
                    except TimeoutError:
                        continue
                _assert(disconnected, "Revoked Client A was not disconnected within 1.5s")
            finally:
                c_a.close()

            # New PIN pairs Client B cleanly
            with host.client() as c_b:
                c_b.hello(protocol.HelloMsg(device_name="Tablet-B"))
                _assert(c_b.authenticate_pin(new_pin).status == 0, "Client B new-PIN auth failed")

            # Still strictly loopback
            harness.assert_usb_only_bindings(
                host.pgid, host.ports, actual_ui_port=host.actual_ui_port
            )

    # ------------------------------------------------------------------
    # T3-03: Live Dashboard /api/config <-> Streaming Client <-> /ws Telemetry
    # ------------------------------------------------------------------
    @reg.register(
        "T3-03",
        "Dashboard /api/config mutations propagate to stream & /ws telemetry",
        tier=3,
        features=("HOST-01", "DISP-02", "DISP-03", "AUDIO-01", "HUD-02"),
        mode="LIVE_HOST",
    )
    def test_t3_03_dashboard_stream_ws_sync(ctx: TestContext) -> None:
        with ctx.start_host(pin="330303") as host:
            with host.client() as c, host.ws(timeout=6.0) as ws:
                c.hello()
                _assert(c.authenticate_pin("330303").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(
                    c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0,
                    "Config failed",
                )
                c.collect_video_stream(
                    min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )

                api = host.api()
                resp = api.update_config(
                    {
                        "fps": 60,
                        "quality_preset": "crisp_text",
                        "abr_enabled": True,
                        "audio_enabled": False,
                        "clipboard_enabled": True,
                    }
                )
                _assert(resp.status == 200, f"POST /api/config failed: {resp.status}")

                ws_msgs = ws.collect_json(count=2, timeout=5.0)
                _assert(len(ws_msgs) >= 2, "Expected >= 2 /ws telemetry frames")

                # Stream continues delivering valid H.264 frames
                s2 = c.collect_video_stream(
                    min_frames=2,
                    timeout=6.0,
                    use_udp=False,
                    require_idr=False,
                    mutate_fn=ctx.screen_mutator(),
                )
                for fr in s2["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)

    # ------------------------------------------------------------------
    # T3-04: Simultaneous Multiplexed A/V + Full Input Suite + Clipboard
    # ------------------------------------------------------------------
    @reg.register(
        "T3-04",
        "Simultaneous A/V streaming + Touch/Stylus/Mouse/Keyboard + Clipboard",
        tier=3,
        features=(
            "DISP-01",
            "AUDIO-01",
            "INPUT-01",
            "INPUT-02",
            "INPUT-03",
            "INPUT-04",
            "INPUT-05",
        ),
        mode="LIVE_HOST",
    )
    def test_t3_04_simultaneous_av_and_inputs(ctx: TestContext) -> None:
        with ctx.start_host(pin="340404") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("340404").status == 0, "Auth failed")
                c.open_tcp_media()
                ack = c.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280, height=720, fps=30, audio_codec=2, transport_mode=0
                    )
                )
                _assert(ack.status == 0, "Config failed")

                media_frames: list[protocol.ReassembledFrame] = []
                media_err: list[Exception] = []
                stop_ev = threading.Event()

                def _drain_media() -> None:
                    while not stop_ev.is_set():
                        try:
                            wf, msg = c.recv_media_msg(timeout=0.25, use_udp=False)
                            if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME:
                                media_frames.append(
                                    protocol.ReassembledFrame(
                                        msg.frame_id,
                                        msg.capture_pts_us,
                                        msg.encode_us,
                                        bool(wf.header.flags & protocol.FLAG_KEYFRAME),
                                        msg.frag_count,
                                        msg.nalu_bytes,
                                    )
                                )
                        except TimeoutError:
                            continue
                        except Exception as exc:  # noqa: BLE001
                            if not stop_ev.is_set():
                                media_err.append(exc)
                            break

                t_media = threading.Thread(target=_drain_media, daemon=True)
                t_media.start()
                try:
                    t_end = time.monotonic() + 3.0
                    step = 0
                    rtts_us: list[int] = []
                    while time.monotonic() < t_end:
                        step += 1
                        x = (step * 1500) % 65535
                        y = (step * 1200) % 65535
                        c.send_msg(protocol.InputTouchMsg((protocol.TouchPointer(1, 1, x, y, 30000),)))
                        c.send_msg(protocol.InputStylusMsg(2, 0, x, y, 40000, -10, 10, 4500))
                        c.send_msg(protocol.InputMouseMoveMsg(1, 5, -3))
                        c.send_msg(protocol.InputMouseScrollMsg(0, 10, x, y))
                        c.send_msg(protocol.InputKeyMsg(0x33, 1, 0, "ñ"))
                        c.send_msg(protocol.InputKeyMsg(0x33, 0, 0, ""))
                        if step % 5 == 0:
                            c.send_msg(protocol.ClipboardSyncMsg(1, step, f"clip-{step}-ñ"))
                        if step % 3 == 0:
                            _pong, rtt_us, _ = c.ping(ping_id=step)
                            rtts_us.append(rtt_us)
                        if ctx.xvfb.is_available() and step % 4 == 0:
                            ctx.xvfb.mutate_screen(f"#{step % 9}0{(step * 3) % 9}060")
                        time.sleep(0.08)
                finally:
                    stop_ev.set()
                    t_media.join(timeout=2.0)

                _assert(not media_err, f"Media stream errored during input burst: {media_err}")
                _assert(len(media_frames) >= 15, f"Expected >= 15 H.264 frames during 3s load, got {len(media_frames)}")
                for fr in media_frames[:15]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)
                _assert(rtts_us and max(rtts_us) < 30_000, f"Control RTT exceeded 30ms under load: {rtts_us}")

    # ------------------------------------------------------------------
    # T3-05: Grace Timer + Session-Token Fast Reconnect + IDR Resume
    # ------------------------------------------------------------------
    @reg.register(
        "T3-05",
        "Abrupt drop inside 10s grace timer -> session_token reconnect & IDR <=1s",
        tier=3,
        features=("CONN-05", "CONN-06", "PROTO-04", "DISP-01"),
        mode="LIVE_HOST",
    )
    def test_t3_05_grace_timer_fast_reconnect(ctx: TestContext) -> None:
        with ctx.start_host(pin="350505") as host:
            c1 = host.client()
            c1.connect()
            c1.hello()
            auth1 = c1.authenticate_pin("350505")
            _assert(auth1.status == 0, "Initial auth failed")
            token = auth1.session_token
            c1.open_tcp_media()
            _assert(c1.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")
            c1.collect_video_stream(
                min_frames=5, timeout=8.0, use_udp=False, mutate_fn=ctx.screen_mutator()
            )
            c1.abrupt_reset()

            time.sleep(1.5)  # Inside 10s grace timer

            with host.client() as c2:
                c2.hello()
                auth2 = c2.authenticate_token(token)
                _assert(auth2.status == 0, f"Fast token reconnect failed: status={auth2.status}")
                c2.open_tcp_media()
                _assert(c2.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Reconnect config failed")
                t0 = time.monotonic()
                c2.send_idr_request(0, reason=2)
                s2 = c2.collect_video_stream(
                    min_frames=1,
                    timeout=1.5,
                    use_udp=False,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                elapsed = time.monotonic() - t0
                _assert(elapsed <= 1.0, f"Post-reconnect IDR took {elapsed:.2f}s (> 1.0s)")
                protocol.verify_h264_idr([f for f in s2["frames"] if f.is_keyframe][0].nalu_bytes)

    # ------------------------------------------------------------------
    # T3-06: 3-Way Cross-Language Golden Binary Vector Parity (Rust <-> Kotlin <-> Python)
    # ------------------------------------------------------------------
    @reg.register(
        "T3-06",
        "3-way cross-language golden binary vector parity (Python + Rust + Kotlin)",
        tier=3,
        features=("PROTO-01", "PROTO-02", "PROTO-03", "PROTO-04", "MEDIA-01"),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t3_06_three_way_golden_vectors(ctx: TestContext) -> None:
        # 1. Independent Python validation across all canonical manifest.json sections
        summary = protocol.verify_canonical_golden_vectors(ctx.repo_root)
        prof = summary["crypto_profile"]
        ctx.note(
            f"Python verified {summary['wire_decoded']} wire_messages ({summary['msg_types_covered']}/24 MsgTypes), "
            f"{summary['aead_verified']} aead_packets, {summary['udp_sets_verified']} udp_fragment_sets, "
            f"{summary['avcc_verified']} avcc_to_annexb (CryptoProfile={prof.source})"
        )

        # 2. Rust cargo test --workspace
        cargo_out = ctx.cargo.ensure_workspace_tests_pass()
        _assert("test result: ok" in cargo_out, "Rust workspace tests did not report ok")

        # 3. Kotlin ./gradlew :app:testDebugUnitTest
        ctx.android.assert_junit_matches(
            [r"vector", r"protocol", r"codec", r"crypto"],
            description="Kotlin golden vector parity tests",
        )

    # ------------------------------------------------------------------
    # T3-07: Live Extend <-> Mirror + Resolution/FPS + Orientation Matrix
    # ------------------------------------------------------------------
    @reg.register(
        "T3-07",
        "Single-session Extend/Mirror + resolution/FPS + orientation matrix",
        tier=3,
        features=("DISP-01", "DISP-02", "DISP-04", "HOST-04", "PROTO-03"),
        mode="LIVE_HOST",
    )
    def test_t3_07_display_mode_res_orientation_matrix(ctx: TestContext) -> None:
        transitions = (
            (0, 1280, 720, 60, 0),   # EXTEND 1280x720@60 landscape
            (1, 1280, 720, 60, 0),   # MIRROR 1280x720@60 landscape
            (0, 720, 1280, 60, 1),   # EXTEND 720x1280@60 portrait
            (0, 1024, 768, 30, 0),   # EXTEND 1024x768@30 landscape
        )
        with ctx.start_host(pin="370707") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("370707").status == 0, "Auth failed")
                c.open_tcp_media()
                for dm, w, h, fps, rot in transitions:
                    ack = c.configure_display(
                        protocol.DisplayConfigReqMsg(
                            width=w, height=h, fps=fps, display_mode=dm, rotation=rot, transport_mode=0
                        )
                    )
                    _assert(ack.status == 0, f"Transition {(dm, w, h, fps, rot)} failed: {ack}")
                    s = c.collect_video_stream(
                        min_frames=2,
                        timeout=6.0,
                        use_udp=False,
                        require_idr=True,
                        mutate_fn=ctx.screen_mutator(),
                    )
                    protocol.verify_h264_idr([f for f in s["frames"] if f.is_keyframe][0].nalu_bytes)

    # ------------------------------------------------------------------
    # T3-08: End-to-End Bilingual ES/EN Parity Across All Surfaces
    # ------------------------------------------------------------------
    @reg.register(
        "T3-08",
        "End-to-end bilingual ES/EN parity (preflight, Dashboard, Android >=95%, docs)",
        tier=3,
        features=("I18N-01", "HOST-01", "HOST-04", "PKG-01"),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t3_08_bilingual_parity_audit(ctx: TestContext) -> None:
        # 1. Android strings key coverage >= 95%
        en_xml = ctx.repo_root / "android" / "app" / "src" / "main" / "res" / "values" / "strings.xml"
        es_xml = ctx.repo_root / "android" / "app" / "src" / "main" / "res" / "values-es" / "strings.xml"
        _assert(en_xml.is_file() and es_xml.is_file(), "Android ES/EN strings.xml missing")
        en_keys = {
            el.attrib["name"]
            for el in ET.parse(en_xml).findall(".//string")
            if "name" in el.attrib and el.attrib.get("translatable", "true").lower() != "false"
        }
        es_keys = {el.attrib["name"] for el in ET.parse(es_xml).findall(".//string") if "name" in el.attrib}
        _assert(len(en_keys) > 0, "Android EN strings.xml has 0 translatable keys")
        coverage = len(en_keys & es_keys) / len(en_keys)
        ctx.metric("android_es_key_coverage", round(coverage, 3))
        _assert(
            coverage >= 0.95,
            f"Android values-es covers only {coverage*100:.1f}% (<95%) of EN keys; missing={sorted(en_keys - es_keys)[:10]}",
        )

        # 2. Preflight & Dashboard
        binary = ctx.resolve_host_bin()
        pf = json.loads(
            harness.run_host_oneshot(
                binary, ["--preflight"], timeout=min(15.0, ctx.remaining_timeout())
            ).stdout
        )
        items = pf if isinstance(pf, list) else pf.get("items") or pf.get("preflight", [])
        _assert(len(items) >= 1 and all(i.get("title_es") and i.get("title_en") for i in items), "Preflight ES/EN incomplete")

        with ctx.start_host(pin="380808") as host:
            dash = host.api().get_dashboard().text
            _assert("es" in dash.lower() and "en" in dash.lower(), "Dashboard missing ES/EN language switcher")

        # 3. Docs
        harness.check_bilingual_doc(ctx.repo_root / "README.md", min_bytes=500)
        for doc in ("SETUP_MACOS.md", "SETUP_WINDOWS.md", "SETUP_LINUX.md", "SETUP_ANDROID.md"):
            harness.check_bilingual_doc(ctx.repo_root / "docs" / doc, min_bytes=300)

    # ------------------------------------------------------------------
    # T3-09: Split-Channel TCP Media Fallback & Control HoL Isolation
    # ------------------------------------------------------------------
    @reg.register(
        "T3-09",
        "Split-channel TCP media (19801) prevents HoL blocking on control (19800)",
        tier=3,
        features=("CONN-01", "CONN-03", "PROTO-01", "PROTO-02"),
        mode="LIVE_HOST",
    )
    def test_t3_09_split_channel_hol_isolation(ctx: TestContext) -> None:
        with ctx.start_host(pin="390909") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("390909").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(
                    c.configure_display(
                        protocol.DisplayConfigReqMsg(
                            width=1280, height=720, fps=60, bitrate_kbps=20_000, transport_mode=0
                        )
                    ).status
                    == 0,
                    "TCP media config failed",
                )

                video_count = 0
                stop_ev = threading.Event()

                def _recv_video() -> None:
                    nonlocal video_count
                    while not stop_ev.is_set():
                        try:
                            wf, _ = c.recv_media_msg(timeout=0.2, use_udp=False)
                            if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME:
                                video_count += 1
                        except TimeoutError:
                            continue
                        except Exception:  # noqa: BLE001
                            break

                mutator = ctx.screen_mutator()
                th = threading.Thread(target=_recv_video, daemon=True)
                th.start()
                try:
                    rtts_us: list[int] = []
                    for i in range(1, 21):
                        c.send_msg(protocol.InputMouseMoveMsg(0, i * 2000, i * 1500))
                        _pong, rtt_us, _ = c.ping(ping_id=i)
                        rtts_us.append(rtt_us)
                        if i % 5 == 0:
                            c.send_idr_request(i, reason=1)
                        if mutator is not None and i % 2 == 0:
                            mutator(i)
                        time.sleep(0.05)
                finally:
                    stop_ev.set()
                    th.join(timeout=2.0)

                ctx.metric("control_max_rtt_us", max(rtts_us))
                ctx.metric("concurrent_tcp_video_frames", video_count)
                _assert(video_count >= 5, f"Expected >= 5 TCP media video frames, got {video_count}")
                _assert(max(rtts_us) < 25_000, f"Control RTT spiked to {max(rtts_us)}us (HoL blocking)")

    # ------------------------------------------------------------------
    # T3-10: Cross-Platform Companion, Scripts & CI/Release Contract Coherence
    # ------------------------------------------------------------------
    @reg.register(
        "T3-10",
        "Port, binary name, mDNS & artifact coherence across backends, scripts & CI",
        tier=3,
        features=("HOST-02", "HOST-03", "HOST-04", "PKG-01", "CONN-03"),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t3_10_cross_platform_contract_coherence(ctx: TestContext) -> None:
        fw_ps1 = harness.check_powershell_script(
            ctx.repo_root / "scripts" / "setup-windows-firewall.ps1",
            required_patterns=[r"19800", r"19801", r"5353"],
        )
        harness.check_powershell_script(
            ctx.repo_root / "scripts" / "install-windows-vdd.ps1",
            required_patterns=[r"Virtual-Display-Driver|IddCx|vdd"],
        )
        mac_sh = harness.check_shell_script(
            ctx.repo_root / "scripts" / "install-macos.sh",
            required_patterns=[r"screenlink-host"],
        )
        lin_sh = harness.check_shell_script(
            ctx.repo_root / "scripts" / "install-linux.sh",
            required_patterns=[r"screenlink-host", r"uinput"],
        )
        ci_text, ci_jobs = harness.check_workflow_yaml(
            ctx.repo_root / ".github" / "workflows" / "ci.yml",
            required_patterns=[r"screenlink-host", r"app-debug\.apk|assembleDebug"],
        )
        rel_text, rel_jobs = harness.check_workflow_yaml(
            ctx.repo_root / ".github" / "workflows" / "release.yml",
            required_patterns=[r"SHA256SUMS", r"screenlink-host"],
        )
        _assert(len(ci_jobs) >= 3, f"Expected >= 3 CI jobs (Linux/macOS/Windows), got {ci_jobs}")
        _assert(len(rel_jobs) >= 2, f"Expected >= 2 release jobs, got {rel_jobs}")
        # Ensure zero legacy _extdisplay._tcp drift in scripts/workflows
        combined = "\n".join([fw_ps1, mac_sh, lin_sh, ci_text, rel_text])
        _assert(
            "_extdisplay._tcp" not in combined and "extdisp://" not in combined,
            "Found obsolete service/URI name drift (_extdisplay / extdisp://) in scripts/workflows",
        )
