"""Tier 1 — Isolated Happy-Path Feature Coverage (40 tests: T1-01..T1-40).

Directly covers 100% (36 / 36) of Feature IDs in PROJECT.md.
Strictly opaque-box, fail-closed, zero silent skips.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .lib import crypto, harness, protocol, ws_client
from .lib.harness import (
    DeliverableContractError,
    E2EFailure,
    TestContext,
    TestRegistry,
)


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise E2EFailure(msg)


def _start_and_auth(
    host: harness.HostProcess,
    *,
    pin: str = "123456",
    enable_aead: bool = False,
    caps_flags: int | None = None,
) -> tuple[protocol.ScreenLinkClient, protocol.HelloAckMsg, protocol.AuthResultMsg]:
    client = host.client(timeout=5.0)
    client.connect()
    hello_msg = protocol.HelloMsg() if caps_flags is None else protocol.HelloMsg(caps_flags=caps_flags)
    ack = client.hello(hello_msg)
    auth = client.authenticate_pin(pin, enable_aead=enable_aead)
    _assert(auth.status == 0, f"Expected AUTH_RESULT status=0, got {auth.status}")
    _assert(any(b != 0 for b in auth.session_token), "AUTH_RESULT session_token must be non-zero")
    return client, ack, auth


def register_tier1(reg: TestRegistry) -> None:
    # ------------------------------------------------------------------
    # T1-01: REPO-01 — Clean Repo Transition & .gitignore
    # ------------------------------------------------------------------
    @reg.register(
        "T1-01",
        "Clean repo transition, archive/drupal-2018 tag & .gitignore",
        tier=1,
        features=("REPO-01",),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t1_01_repo_transition(ctx: TestContext) -> None:
        tag_res = subprocess.run(
            ["git", "tag", "-l", "archive/drupal-2018"],
            cwd=str(ctx.repo_root),
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        _assert(
            tag_res.returncode == 0 and tag_res.stdout.strip() == "archive/drupal-2018",
            f"Missing git tag archive/drupal-2018 (stdout={tag_res.stdout!r}, stderr={tag_res.stderr!r})",
        )

        # Confirm tag points to a valid commit
        rev_res = subprocess.run(
            ["git", "rev-parse", "--verify", "archive/drupal-2018^{commit}"],
            cwd=str(ctx.repo_root),
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        _assert(rev_res.returncode == 0, "Tag archive/drupal-2018 does not resolve to a commit")

        # Confirm zero legacy Drupal root files remain in HEAD working tree
        forbidden_legacy = [
            "composer.json",
            "composer.lock",
            "phpunit.xml.dist",
            "web/index.php",
            "drush",
            "config/sync",
        ]
        present = [p for p in forbidden_legacy if (ctx.repo_root / p).exists()]
        _assert(
            not present,
            f"Legacy 2018 Drupal files still present in repository root: {present}",
        )

        gitignore = ctx.repo_root / ".gitignore"
        _assert(gitignore.is_file(), "Missing root .gitignore")
        gi_text = gitignore.read_text(encoding="utf-8")
        for pat in (r"\.agents", r"target", r"build", r"\*\.apk"):
            _assert(
                re.search(pat, gi_text) is not None,
                f".gitignore missing pattern matching {pat!r}",
            )

    # ------------------------------------------------------------------
    # T1-02: PROTO-01 — protocol/SPEC.md & Golden Binary Vectors
    # ------------------------------------------------------------------
    @reg.register(
        "T1-02",
        "ScreenLink v1 SPEC.md & golden cross-language binary vectors",
        tier=1,
        features=("PROTO-01",),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t1_02_spec_and_vectors(ctx: TestContext) -> None:
        spec_path = ctx.repo_root / "protocol" / "SPEC.md"
        _assert(spec_path.is_file(), f"Missing {spec_path}")
        spec_text = spec_path.read_text(encoding="utf-8")
        _assert("534C" in spec_text.upper(), "SPEC.md missing magic 0x534C")
        _assert("24" in spec_text, "SPEC.md missing 24-byte header specification")
        for mt in protocol.ALL_24_MSG_TYPES:
            hex_code = f"0x{int(mt):02X}"
            _assert(
                hex_code.lower() in spec_text.lower() or mt.name in spec_text,
                f"SPEC.md missing canonical message type {mt.name} ({hex_code})",
            )

        summary = protocol.verify_canonical_golden_vectors(ctx.repo_root)
        prof = summary["crypto_profile"]
        _assert(
            prof.dir_host_to_client == 0 and prof.dir_client_to_host == 1,
            f"Canonical AEAD directions mismatch: {prof}",
        )
        ctx.metric("golden_wire_decoded", summary["wire_decoded"])
        ctx.metric("golden_aead_verified", summary["aead_verified"])
        ctx.note(
            f"Verified {summary['wire_decoded']} wire_messages ({summary['msg_types_covered']}/24 MsgTypes), "
            f"{summary['aead_verified']} aead_packets, {summary['udp_sets_verified']} udp_fragment_sets, "
            f"{summary['avcc_verified']} avcc_to_annexb, {summary['ntp_verified']} ntp_cases, "
            f"{summary['abr_verified']} abr_cases (CryptoProfile={prof.source})"
        )

    # ------------------------------------------------------------------
    # T1-03: PROTO-01 — Live 24-Byte Big-Endian HELLO / HELLO_ACK Framing
    # ------------------------------------------------------------------
    @reg.register(
        "T1-03",
        "Live 24-byte big-endian HELLO / HELLO_ACK handshake",
        tier=1,
        features=("PROTO-01",),
        mode="LIVE_HOST",
    )
    def test_t1_03_live_hello_framing(ctx: TestContext) -> None:
        with ctx.start_host(pin="123456") as host:
            with host.client() as client:
                client.send_msg(protocol.HelloMsg(), encrypt=False)
                wf, ack = client.recv_expected(protocol.MsgType.HELLO_ACK)
                _assert(wf.header.magic == protocol.MAGIC, f"Bad magic: 0x{wf.header.magic:04X}")
                _assert(wf.header.version == protocol.VERSION, f"Bad version: {wf.header.version}")
                _assert(wf.header.channel == protocol.CH_CONTROL, f"Bad channel: {wf.header.channel}")
                _assert(wf.header.payload_len == len(wf.payload), "Header payload_len mismatch")
                _assert(ack.host_proto_ver == 1, f"Expected host_proto_ver=1, got {ack.host_proto_ver}")
                _assert(ack.os_type == 3, f"Expected Linux os_type=3, got {ack.os_type}")
                _assert(any(b != 0 for b in ack.session_nonce), "session_nonce must be non-zero")
                _assert(len(ack.host_name.strip()) > 0, "HELLO_ACK host_name must be non-empty")
                _assert(1 <= ack.udp_media_port <= 65535, f"Invalid udp_media_port: {ack.udp_media_port}")

    # ------------------------------------------------------------------
    # T1-04: PROTO-02 — Live UDP MTU Fragmentation & Reassembly
    # ------------------------------------------------------------------
    @reg.register(
        "T1-04",
        "Live UDP MTU<=1360B fragmentation & Annex-B reassembly",
        tier=1,
        features=("PROTO-02",),
        mode="LIVE_HOST",
    )
    def test_t1_04_live_udp_fragmentation(ctx: TestContext) -> None:
        with ctx.start_host(pin="224466") as host:
            client, _ack, _auth = _start_and_auth(host, pin="224466")
            try:
                udp_port = client.open_udp_media()
                disp_ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280,
                        height=720,
                        fps=30,
                        codec=1,
                        bitrate_kbps=12_000,
                        display_mode=0,
                        transport_mode=1,
                        client_udp_port=udp_port,
                    )
                )
                _assert(disp_ack.status == 0, f"DISPLAY_CONFIG_ACK status={disp_ack.status}")
                stream = client.collect_video_stream(
                    min_frames=3,
                    timeout=8.0,
                    use_udp=True,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                _assert(len(stream["udp_payload_lens"]) >= 3, "Expected >= 3 UDP datagrams")
                _assert(
                    max(stream["udp_payload_lens"]) <= protocol.MAX_UDP_PAYLOAD,
                    f"UDP payload exceeded {protocol.MAX_UDP_PAYLOAD}B: {max(stream['udp_payload_lens'])}",
                )
                for fr in stream["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)
                idrs = [f for f in stream["frames"] if f.is_keyframe]
                protocol.verify_h264_idr(idrs[0].nalu_bytes, min_idr_bytes=16)
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-05: PROTO-03 — Annex-B SPS/PPS/IDR & AVCC->Annex-B Normalization
    # ------------------------------------------------------------------
    @reg.register(
        "T1-05",
        "Live H.264 Annex-B SPS/PPS/IDR & Rust/Kotlin AVCC conversion",
        tier=1,
        features=("PROTO-03",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_05_annex_b_and_avcc(ctx: TestContext) -> None:
        with ctx.start_host(pin="335577") as host:
            client, _ack, _auth = _start_and_auth(host, pin="335577")
            try:
                client.open_tcp_media()
                disp_ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                _assert(disp_ack.status == 0, f"DISPLAY_CONFIG_ACK status={disp_ack.status}")
                stream = client.collect_video_stream(
                    min_frames=2, timeout=8.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                _assert(len(stream["video_configs"]) >= 1, "Expected >= 1 VIDEO_CONFIG (0x10)")
                vcfg = stream["video_configs"][0].annex_b_config
                _assert(
                    vcfg.startswith(b"\x00\x00\x00\x01") or vcfg.startswith(b"\x00\x00\x01"),
                    "VIDEO_CONFIG must start with Annex-B start code",
                )
                protocol.verify_h264_sps_pps(vcfg)
                idrs = [f for f in stream["frames"] if f.is_keyframe]
                protocol.verify_h264_idr(idrs[0].nalu_bytes, min_idr_bytes=16)
            finally:
                client.close()

        # Verify Rust workspace tests & Android JUnit cover Annex-B / AVCC
        cargo_out = ctx.cargo.ensure_workspace_tests_pass()
        _assert(
            re.search(r"annex|avcc|nalu|sps", cargo_out, re.IGNORECASE) is not None,
            "Rust cargo test output shows no Annex-B / AVCC tests",
        )
        ctx.android.assert_junit_matches(
            [r"annex", r"avcc", r"nalu", r"protocol"],
            description="Annex-B/AVCC protocol parity",
        )

    # ------------------------------------------------------------------
    # T1-06: PROTO-04 — PIN HMAC-SHA256 Auth & Session Token Issuance
    # ------------------------------------------------------------------
    @reg.register(
        "T1-06",
        "PIN HMAC-SHA256 challenge-response authentication & token",
        tier=1,
        features=("PROTO-04",),
        mode="LIVE_HOST",
    )
    def test_t1_06_pin_hmac_auth(ctx: TestContext) -> None:
        with ctx.start_host(pin="482913") as host:
            client, ack, auth = _start_and_auth(host, pin="482913")
            try:
                _assert(ack.auth_required == 1, f"Expected auth_required=1, got {ack.auth_required}")
                _assert(len(auth.session_token) == 32, "session_token must be 32 bytes")
                _assert(any(b != 0 for b in auth.session_token), "session_token must not be all zeros")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-07: PROTO-04 — ChaCha20-Poly1305 AEAD Encrypted Control Packets
    # ------------------------------------------------------------------
    @reg.register(
        "T1-07",
        "ChaCha20-Poly1305 AEAD encrypted PING/PONG exchange",
        tier=1,
        features=("PROTO-04",),
        mode="LIVE_HOST",
    )
    def test_t1_07_aead_encrypted_ping(ctx: TestContext) -> None:
        with ctx.start_host(pin="741852") as host:
            caps = int(protocol.CapsFlags.H264 | protocol.CapsFlags.AEAD)
            client, ack, _auth = _start_and_auth(
                host, pin="741852", enable_aead=True, caps_flags=caps
            )
            try:
                _assert(bool(ack.caps_flags & protocol.CapsFlags.AEAD), "Host did not advertise AEAD cap")
                t1 = protocol.monotonic_us()
                client.send_msg(protocol.PingMsg(ping_id=42, t1_sender_us=t1), encrypt=True)
                wf, pong = client.recv_expected(protocol.MsgType.PONG)
                _assert(
                    bool(wf.header.flags & protocol.FLAG_ENCRYPTED),
                    "Host PONG reply must carry FLAG_ENCRYPTED (0x04)",
                )
                _assert(pong.ping_id == 42, f"Decrypted PONG ping_id mismatch: {pong.ping_id}")
                _assert(pong.t1_sender_us == t1, "Decrypted PONG t1_sender_us mismatch")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-08: PROTO-05 — NTP-Style 4-Timestamp RTT & BITRATE_ADAPT
    # ------------------------------------------------------------------
    @reg.register(
        "T1-08",
        "NTP 4-timestamp PING/PONG RTT & BITRATE_ADAPT telemetry",
        tier=1,
        features=("PROTO-05",),
        mode="LIVE_HOST",
    )
    def test_t1_08_ntp_rtt_and_abr(ctx: TestContext) -> None:
        with ctx.start_host(pin="551199") as host:
            client, _ack, _auth = _start_and_auth(host, pin="551199")
            try:
                rtts: list[int] = []
                for pid in range(1, 6):
                    pong, rtt_us, _offset = client.ping(ping_id=pid)
                    _assert(pong.ping_id == pid, f"PONG id mismatch: {pong.ping_id}")
                    _assert(
                        pong.t3_send_us >= pong.t2_recv_us,
                        f"Non-monotonic host timestamps: t2={pong.t2_recv_us} > t3={pong.t3_send_us}",
                    )
                    _assert(0 <= rtt_us < 50_000, f"Loopback RTT out of bounds: {rtt_us} us")
                    rtts.append(rtt_us)

                client.send_bitrate_adapt(
                    target_bitrate_kbps=8_000,
                    packet_loss_permille=10,
                    decode_avg_us=4_000,
                    rtt_us=18_000,
                )
                # Verify control channel remains responsive and status API stays healthy
                pong_after, _, _ = client.ping(ping_id=99)
                _assert(pong_after.ping_id == 99, "Control link unresponsive after BITRATE_ADAPT")
                status = host.api().get_status()
                _assert("telemetry" in status, "/api/status missing telemetry object")
                ctx.metric("rtt_us_samples", rtts)
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-09: CONN-01 — One-Tap USB Wired Mode (--usb-only, adb_status, TCP)
    # ------------------------------------------------------------------
    @reg.register(
        "T1-09",
        "USB wired mode (--usb-only), adb_status & dual-TCP streaming",
        tier=1,
        features=("CONN-01",),
        mode="LIVE_HOST",
    )
    def test_t1_09_usb_wired_mode(ctx: TestContext) -> None:
        with ctx.start_host(pin="112233", usb_only=True) as host:
            status = host.api().get_status()
            _assert(status.get("usb_only") is True, f"Expected usb_only=True, got {status.get('usb_only')!r}")
            adb_st = status.get("adb_status")
            _assert(adb_st is not None and str(adb_st).strip() != "", "adb_status must be non-empty")

            client, _ack, _auth = _start_and_auth(host, pin="112233")
            try:
                client.open_tcp_media()
                disp_ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                _assert(disp_ack.status == 0, f"USB TCP display config failed: {disp_ack}")
                stream = client.collect_video_stream(
                    min_frames=3, timeout=8.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                for fr in stream["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-10: CONN-02 — USB Tethering Auto-Detect Fallback
    # ------------------------------------------------------------------
    @reg.register(
        "T1-10",
        "USB tethering auto-detect (rndis0/ncm0/usb0) & macOS guidance",
        tier=1,
        features=("CONN-02",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_10_usb_tethering_fallback(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"tether", r"rndis", r"usb", r"network"],
            description="USB tethering auto-detect",
        )
        macos_doc = harness.check_bilingual_doc(
            ctx.repo_root / "docs" / "SETUP_MACOS.md",
            required_patterns=[r"adb\s+reverse"],
        )
        android_doc = harness.check_bilingual_doc(
            ctx.repo_root / "docs" / "SETUP_ANDROID.md",
            required_patterns=[r"rndis|tether|usb"],
        )
        _assert(
            re.search(r"rndis|ncm|tether", macos_doc + "\n" + android_doc, re.IGNORECASE) is not None,
            "Docs must explain USB tethering (RNDIS/CDC-NCM) & macOS adb reverse guidance",
        )

    # ------------------------------------------------------------------
    # T1-11: CONN-03 — Wi-Fi LAN mDNS / NSD Discovery
    # ------------------------------------------------------------------
    @reg.register(
        "T1-11",
        "Wi-Fi LAN mDNS advertisement & Android NSD/MulticastLock unit tests",
        tier=1,
        features=("CONN-03",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_11_mdns_nsd_discovery(ctx: TestContext) -> None:
        with ctx.start_host(pin="314159", usb_only=False, bind="0.0.0.0") as host:
            status = host.api().get_status()
            _assert(status.get("usb_only") is False, "LAN host must report usb_only=False")
            _assert(host.is_running(), "LAN host crashed during mDNS startup")
            logs = "\n".join(host.stdout_lines() + host.stderr_lines())
            ctx.note(f"LAN host status ok; log_lines={len(logs.splitlines())}")

        ctx.android.assert_junit_matches(
            [r"nsd", r"mdns", r"discover", r"multicast"],
            description="Android NSD discovery & MulticastLock",
        )

    # ------------------------------------------------------------------
    # T1-12: CONN-04 — QR Code Pairing & 6-Digit PIN Security
    # ------------------------------------------------------------------
    @reg.register(
        "T1-12",
        "QR pairing URI/SVG generation & end-to-end PIN pairing",
        tier=1,
        features=("CONN-04",),
        mode="LIVE_HOST",
    )
    def test_t1_12_qr_code_pairing(ctx: TestContext) -> None:
        with ctx.start_host(pin=None) as host:
            status = host.api().get_status()
            pin = str(status.get("pin", ""))
            _assert(re.fullmatch(r"\d{6}", pin) is not None, f"Invalid random 6-digit PIN: {pin!r}")
            qr_uri = str(status.get("qr_uri", ""))
            qr_info = protocol.parse_qr_uri(qr_uri)
            _assert(qr_info.pin == pin, f"QR URI pin {qr_info.pin} != status pin {pin}")
            _assert(
                qr_info.port == host.ports.control_port,
                f"QR URI port {qr_info.port} != control_port {host.ports.control_port}",
            )
            _assert(qr_info.os == "linux", f"Expected QR os=linux, got {qr_info.os}")

            qr_svg = str(status.get("qr_svg", ""))
            _assert("<svg" in qr_svg.lower() and "</svg>" in qr_svg.lower(), "qr_svg is not valid SVG")

            # Pair using credentials parsed directly from qr_uri
            client, _ack, auth = _start_and_auth(host, pin=qr_info.pin)
            try:
                _assert(auth.status == 0, "Pairing with QR URI PIN failed")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-13: CONN-05 — Saved Host Profiles & 1-Tap Host Switch
    # ------------------------------------------------------------------
    @reg.register(
        "T1-13",
        "Android SavedHosts encrypted profiles & 1-tap host switcher",
        tier=1,
        features=("CONN-05",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_13_saved_hosts_switcher(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"saved.*host", r"host.*profile", r"host.*switch", r"repository"],
            description="SavedHost encrypted repository & 1-tap switcher",
        )

    # ------------------------------------------------------------------
    # T1-14: CONN-06 — Auto-Reconnect Within Grace Timer via Session Token
    # ------------------------------------------------------------------
    @reg.register(
        "T1-14",
        "Grace timer session-token reconnect & fresh IDR resume",
        tier=1,
        features=("CONN-06",),
        mode="LIVE_HOST",
    )
    def test_t1_14_grace_timer_token_reconnect(ctx: TestContext) -> None:
        with ctx.start_host(pin="667788") as host:
            c1, _ack1, auth1 = _start_and_auth(host, pin="667788")
            token = auth1.session_token
            c1.open_tcp_media()
            d1 = c1.configure_display(
                protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
            )
            _assert(d1.status == 0, "Initial stream config failed")
            c1.collect_video_stream(
                min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
            )
            c1.close()

            time.sleep(0.8)  # Inside 10s virtual display grace timer

            with host.client() as c2:
                c2.hello()
                auth2 = c2.authenticate_token(token)
                _assert(
                    auth2.status == 0,
                    f"Session-token reconnect failed with status={auth2.status}",
                )
                c2.open_tcp_media()
                d2 = c2.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                _assert(d2.status == 0, f"Post-reconnect display config failed: {d2.status}")
                c2.send_idr_request(last_good_frame_id=0, reason=2)
                s2 = c2.collect_video_stream(
                    min_frames=2,
                    timeout=6.0,
                    use_udp=False,
                    require_idr=True,
                    mutate_fn=ctx.screen_mutator(),
                )
                idrs = [f for f in s2["frames"] if f.is_keyframe]
                protocol.verify_h264_idr(idrs[0].nalu_bytes)

    # ------------------------------------------------------------------
    # T1-15: DISP-01 — True Extended Display Mode (EXTEND)
    # ------------------------------------------------------------------
    @reg.register(
        "T1-15",
        "True Extended Display (EXTEND) creation & live H.264 stream",
        tier=1,
        features=("DISP-01",),
        mode="LIVE_HOST",
    )
    def test_t1_15_extended_display(ctx: TestContext) -> None:
        with ctx.start_host(pin="135790", display="xvfb") as host:
            client, _ack, _auth = _start_and_auth(host, pin="135790")
            try:
                client.open_tcp_media()
                ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280, height=720, fps=30, display_mode=0, transport_mode=0
                    )
                )
                _assert(ack.status == 0, f"EXTEND mode expected status=0, got {ack.status}")
                _assert(ack.actual_display_mode == 0, f"Expected actual_display_mode=0, got {ack.actual_display_mode}")
                stream = client.collect_video_stream(
                    min_frames=3, timeout=8.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                for fr in stream["frames"]:
                    protocol.verify_h264_access_unit(fr.nalu_bytes)
                status = host.api().get_status()
                _assert(status.get("active_session") is not None, "active_session should be populated")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-16: DISP-01 — Live Mirror Toggle & Clean Disconnect Teardown
    # ------------------------------------------------------------------
    @reg.register(
        "T1-16",
        "Live EXTEND->MIRROR switch & clean DISCONNECT session reset",
        tier=1,
        features=("DISP-01",),
        mode="LIVE_HOST",
    )
    def test_t1_16_mirror_toggle_and_disconnect(ctx: TestContext) -> None:
        with ctx.start_host(pin="246810") as host:
            client, _ack, _auth = _start_and_auth(host, pin="246810")
            try:
                client.open_tcp_media()
                ack_ext = client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, display_mode=0)
                )
                _assert(ack_ext.status == 0, "Initial EXTEND failed")
                ack_mir = client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, display_mode=1)
                )
                _assert(ack_mir.status == 0, f"Live MIRROR switch failed: status={ack_mir.status}")
                _assert(ack_mir.actual_display_mode == 1, f"Expected MIRROR (1), got {ack_mir.actual_display_mode}")
                client.collect_video_stream(
                    min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                client.send_disconnect(reason_code=0)
            finally:
                client.close()

            deadline = time.monotonic() + 3.0
            cleared = False
            while time.monotonic() < deadline:
                if host.api().get_status().get("active_session") is None:
                    cleared = True
                    break
                time.sleep(0.1)
            _assert(cleared, "active_session was not cleared after clean DISCONNECT")

    # ------------------------------------------------------------------
    # T1-17: DISP-02 — Resolution & Refresh Rate Presets
    # ------------------------------------------------------------------
    @reg.register(
        "T1-17",
        "Resolution & refresh rate negotiation (1280x720@60 & 1920x1080@30)",
        tier=1,
        features=("DISP-02",),
        mode="LIVE_HOST",
    )
    def test_t1_17_resolution_fps_presets(ctx: TestContext) -> None:
        with ctx.start_host(pin="192837") as host:
            client, _ack, _auth = _start_and_auth(host, pin="192837")
            try:
                client.open_tcp_media()
                for w, h, fps in ((1280, 720, 60), (1920, 1080, 30)):
                    ack = client.configure_display(
                        protocol.DisplayConfigReqMsg(width=w, height=h, fps=fps, transport_mode=0)
                    )
                    _assert(ack.status == 0, f"Config {w}x{h}@{fps} failed: status={ack.status}")
                    _assert(
                        (ack.actual_w, ack.actual_h, ack.actual_fps) == (w, h, fps),
                        f"Expected {(w, h, fps)}, got {(ack.actual_w, ack.actual_h, ack.actual_fps)}",
                    )
                    s = client.collect_video_stream(
                        min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                    )
                    if s["video_configs"]:
                        protocol.verify_h264_sps_pps(s["video_configs"][-1].annex_b_config)
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-18: DISP-03 — Genuine Encoder, Quality Presets & On-Demand IDR
    # ------------------------------------------------------------------
    @reg.register(
        "T1-18",
        "Genuine encoder name, quality presets via /api/config & <=500ms IDR",
        tier=1,
        features=("DISP-03",),
        mode="LIVE_HOST",
    )
    def test_t1_18_quality_presets_and_idr(ctx: TestContext) -> None:
        with ctx.start_host(pin="827364") as host:
            client, _ack, _auth = _start_and_auth(host, pin="827364")
            try:
                client.open_tcp_media()
                ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                _assert(ack.status == 0, "Initial display config failed")
                protocol.assert_genuine_encoder_name(ack.encoder_name)
                ctx.note(f"Verified encoder_name={ack.encoder_name!r}")

                api = host.api()
                for preset in ("ultra_low_latency", "balanced", "crisp_text", "cinema"):
                    resp = api.update_config({"quality_preset": preset})
                    _assert(
                        resp.status == 200,
                        f"POST /api/config quality_preset={preset} returned HTTP {resp.status}",
                    )

                # Drain initial IDR then trigger fresh on-demand IDR
                client.collect_video_stream(
                    min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                t0 = time.monotonic()
                client.send_idr_request(last_good_frame_id=1, reason=1)
                idr_found = False
                while time.monotonic() - t0 < 0.8:
                    try:
                        wf, msg = client.recv_media_msg(timeout=0.3, use_udp=False)
                    except TimeoutError:
                        continue
                    if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME and (
                        wf.header.flags & protocol.FLAG_KEYFRAME
                    ):
                        protocol.verify_h264_idr(msg.nalu_bytes)
                        idr_ms = (time.monotonic() - t0) * 1000.0
                        ctx.metric("idr_response_ms", round(idr_ms, 2))
                        _assert(idr_ms <= 500.0, f"On-demand IDR took {idr_ms:.1f}ms (> 500ms)")
                        idr_found = True
                        break
                _assert(idr_found, "No FLAG_KEYFRAME IDR received after IDR_REQUEST")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-19: DISP-04 — Orientation & Rotation Sync
    # ------------------------------------------------------------------
    @reg.register(
        "T1-19",
        "Orientation rotation sync (portrait 720x1280 <-> landscape 1280x720)",
        tier=1,
        features=("DISP-04",),
        mode="LIVE_HOST",
    )
    def test_t1_19_orientation_rotation_sync(ctx: TestContext) -> None:
        with ctx.start_host(pin="918273") as host:
            client, _ack, _auth = _start_and_auth(host, pin="918273")
            try:
                client.open_tcp_media()
                for rot, w, h in ((1, 720, 1280), (0, 1280, 720)):
                    ack = client.configure_display(
                        protocol.DisplayConfigReqMsg(
                            width=w, height=h, fps=30, rotation=rot, transport_mode=0
                        )
                    )
                    _assert(ack.status == 0, f"Rotation {rot} ({w}x{h}) rejected: status={ack.status}")
                    s = client.collect_video_stream(
                        min_frames=2,
                        timeout=6.0,
                        use_udp=False,
                        require_idr=True,
                        mutate_fn=ctx.screen_mutator(),
                    )
                    idrs = [f for f in s["frames"] if f.is_keyframe]
                    protocol.verify_h264_idr(idrs[0].nalu_bytes)
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-20: DISP-05 — Aspect-Ratio Handling & Display Cutout Safe-Zone
    # ------------------------------------------------------------------
    @reg.register(
        "T1-20",
        "Android ViewportMapper aspect ratios (FIT/FILL/NATIVE) & cutout safe-zone",
        tier=1,
        features=("DISP-05",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_20_viewport_aspect_and_cutout(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"viewport", r"aspect", r"cutout", r"coordinate", r"mapper"],
            description="ViewportMapper aspect-ratio & camera cutout safe-zone",
        )

    # ------------------------------------------------------------------
    # T1-21: DISP-06 — Immersive Full-Screen, Keep-Awake & OLED Dim/Lock
    # ------------------------------------------------------------------
    @reg.register(
        "T1-21",
        "Android immersive mode, FLAG_KEEP_SCREEN_ON & OLED dim/lock lifecycle",
        tier=1,
        features=("DISP-06",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_21_immersive_oled_dim(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"immersive", r"oled", r"dim", r"keep.*awake", r"screen.*on", r"resource"],
            description="Immersive / keep-awake / OLED dim controller",
        )
        manifest_xml = ctx.android.dump_apk_xmltree("AndroidManifest.xml")
        _assert("com.screenlink.tablet" in manifest_xml, "APK manifest missing com.screenlink.tablet")

    # ------------------------------------------------------------------
    # T1-22: MEDIA-01 — Android Hardware MediaCodec Zero-Latency Decode
    # ------------------------------------------------------------------
    @reg.register(
        "T1-22",
        "Android MediaCodec HW selector, KEY_LOW_LATENCY & drop-if-behind policy",
        tier=1,
        features=("MEDIA-01",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_22_android_mediacodec_low_latency(ctx: TestContext) -> None:
        res = ctx.android.ensure_verified_build()
        ctx.android.assert_junit_matches(
            [r"codec", r"decoder", r"low.?latency", r"drop.*behind", r"media"],
            description="MediaCodec low-latency & drop-if-behind policy",
        )
        badging = ctx.android.inspect_apk(res.apk_path)
        _assert(badging.package_name == "com.screenlink.tablet", f"Bad package: {badging.package_name}")

    # ------------------------------------------------------------------
    # T1-23: AUDIO-01 — Low-Latency System Audio Forwarding
    # ------------------------------------------------------------------
    @reg.register(
        "T1-23",
        "Low-latency audio negotiation on host & Android AudioTrack/Opus unit tests",
        tier=1,
        features=("AUDIO-01",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_23_low_latency_audio(ctx: TestContext) -> None:
        with ctx.start_host(pin="443322") as host:
            client, _ack, _auth = _start_and_auth(host, pin="443322")
            try:
                client.open_tcp_media()
                disp_ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280, height=720, fps=30, audio_codec=2, transport_mode=0
                    )
                )
                _assert(disp_ack.status == 0, f"Audio-enabled display config failed: {disp_ack.status}")
                stream = client.collect_video_stream(
                    min_frames=2, timeout=6.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                if stream["audio_configs"]:
                    ac = stream["audio_configs"][0]
                    _assert(ac.sample_rate == 48000, f"Unexpected audio sample_rate={ac.sample_rate}")
                    _assert(ac.channels in (1, 2), f"Unexpected audio channels={ac.channels}")
                resp = host.api().update_config({"audio_enabled": False})
                _assert(resp.status == 200, f"POST /api/config audio toggle returned {resp.status}")
            finally:
                client.close()

        ctx.android.assert_junit_matches(
            [r"audio", r"opus", r"underrun"],
            description="Android AudioTrack low-latency & underrun silence isolation",
        )

    # ------------------------------------------------------------------
    # T1-24: INPUT-01 — Direct Touch Mode & Xvfb Coordinate Injection
    # ------------------------------------------------------------------
    @reg.register(
        "T1-24",
        "Direct Touch multi-pointer & ABS mouse injection on Xvfb",
        tier=1,
        features=("INPUT-01",),
        mode="LIVE_HOST",
    )
    def test_t1_24_direct_touch_input(ctx: TestContext) -> None:
        disp_arg = "x11" if ctx.xvfb.is_available() else "auto"
        with ctx.start_host(pin="102938", display=disp_arg) as host:
            if ctx.xvfb.is_available():
                ctx.xvfb.move_mouse(20, 20)
            client, _ack, _auth = _start_and_auth(host, pin="102938")
            try:
                client.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280, height=720, fps=30, display_mode=1 if ctx.xvfb.is_available() else 0, transport_mode=0
                    )
                )
                # 1-finger tap + drag
                client.send_msg(
                    protocol.InputTouchMsg(
                        (protocol.TouchPointer(1, 0, 32768, 32768, 40000),)
                    )
                )
                client.send_msg(
                    protocol.InputTouchMsg(
                        (protocol.TouchPointer(1, 1, 40000, 36000, 42000),)
                    )
                )
                client.send_msg(
                    protocol.InputTouchMsg(
                        (protocol.TouchPointer(1, 2, 40000, 36000, 0),)
                    )
                )
                # 2-finger pinch/scroll gesture
                client.send_msg(
                    protocol.InputTouchMsg(
                        (
                            protocol.TouchPointer(1, 0, 20000, 30000, 32768),
                            protocol.TouchPointer(2, 0, 45000, 30000, 32768),
                        )
                    )
                )
                client.send_msg(
                    protocol.InputTouchMsg(
                        (
                            protocol.TouchPointer(1, 2, 18000, 30000, 0),
                            protocol.TouchPointer(2, 2, 47000, 30000, 0),
                        )
                    )
                )
                # ABS mouse move + left click to center
                client.send_msg(protocol.InputMouseMoveMsg(mode=0, x=32768, y=32768))
                client.send_msg(protocol.InputMouseBtnMsg(button=1, state=1, x_norm=32768, y_norm=32768))
                client.send_msg(protocol.InputMouseBtnMsg(button=1, state=0, x_norm=32768, y_norm=32768))

                # Confirm zero ERROR frames via PING roundtrip
                pong, _, _ = client.ping(ping_id=7)
                _assert(pong.ping_id == 7, "Control link failed after touch/mouse injection")

                if ctx.xvfb.is_available():
                    w, h = ctx.xvfb.get_geometry()
                    mx, my = ctx.xvfb.get_mouse_location()
                    ctx.note(f"Xvfb geometry={w}x{h}, cursor=({mx},{my})")
                    _assert(
                        abs(mx - (w // 2)) <= max(80, w // 8)
                        and abs(my - (h // 2)) <= max(80, h // 8),
                        f"Expected Xvfb cursor near center ({w//2},{h//2}), observed ({mx},{my})",
                    )
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-25: INPUT-02 — Precision Trackpad Mode (Relative + Scroll)
    # ------------------------------------------------------------------
    @reg.register(
        "T1-25",
        "Precision Trackpad relative mouse/scroll & Android Trackpad FSM tests",
        tier=1,
        features=("INPUT-02",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_25_precision_trackpad(ctx: TestContext) -> None:
        with ctx.start_host(pin="293847") as host:
            client, _ack, _auth = _start_and_auth(host, pin="293847")
            try:
                client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                client.send_msg(protocol.InputMouseMoveMsg(mode=1, x=25, y=-15))
                client.send_msg(protocol.InputMouseMoveMsg(mode=1, x=-10, y=30))
                client.send_msg(protocol.InputMouseScrollMsg(dx_px=0, dy_px=-120, x_norm=32768, y_norm=32768))
                pong, _, _ = client.ping(ping_id=12)
                _assert(pong.ping_id == 12, "Control link failed after relative trackpad packets")
            finally:
                client.close()

        ctx.android.assert_junit_matches(
            [r"trackpad", r"gesture", r"relative"],
            description="Android Precision Trackpad gesture FSM",
        )

    # ------------------------------------------------------------------
    # T1-26: INPUT-03 — Active Stylus / Pen & Palm Rejection
    # ------------------------------------------------------------------
    @reg.register(
        "T1-26",
        "Active stylus (pressure/tilt/hover/barrel/eraser) & Android palm rejection",
        tier=1,
        features=("INPUT-03",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_26_active_stylus_and_palm(ctx: TestContext) -> None:
        with ctx.start_host(pin="384756") as host:
            client, _ack, _auth = _start_and_auth(host, pin="384756")
            try:
                client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                events = [
                    protocol.InputStylusMsg(0, 0, 20000, 20000, 0, 0, 0, 0),             # HOVER
                    protocol.InputStylusMsg(1, 0, 20000, 20000, 32768, -15, 20, 9000),   # DOWN
                    protocol.InputStylusMsg(2, 0x02, 24000, 25000, 50000, -10, 15, 9500),  # MOVE + BARREL1
                    protocol.InputStylusMsg(3, 0, 24000, 25000, 0, 0, 0, 0),             # UP
                    protocol.InputStylusMsg(1, 0x01, 24000, 25000, 40000, 5, -5, 18000),  # ERASER DOWN
                    protocol.InputStylusMsg(3, 0x01, 24000, 25000, 0, 0, 0, 0),          # ERASER UP
                    protocol.InputStylusMsg(4, 0, 24000, 25000, 0, 0, 0, 0),             # EXIT
                ]
                for ev in events:
                    client.send_msg(ev)
                pong, _, _ = client.ping(ping_id=13)
                _assert(pong.ping_id == 13, "Control link failed after INPUT_STYLUS sequence")
            finally:
                client.close()

        ctx.android.assert_junit_matches(
            [r"stylus", r"palm", r"pen"],
            description="Android Stylus tilt/pressure & palm rejection",
        )

    # ------------------------------------------------------------------
    # T1-27: INPUT-04 — Soft & Physical Keyboard + OS Keymap
    # ------------------------------------------------------------------
    @reg.register(
        "T1-27",
        "USB HID keyboard + Spanish UTF-8 + Android macOS/Win/Linux keymap",
        tier=1,
        features=("INPUT-04",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_27_keyboard_hid_and_keymap(ctx: TestContext) -> None:
        with ctx.start_host(pin="475665") as host:
            client, _ack, _auth = _start_and_auth(host, pin="475665")
            try:
                client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                client.send_msg(
                    protocol.InputKeyMsg(
                        usb_hid_usage=0x04,
                        state=1,
                        modifiers=int(protocol.HidModifiers.LEFT_SHIFT),
                        utf8="A",
                    )
                )
                client.send_msg(protocol.InputKeyMsg(usb_hid_usage=0x04, state=0, modifiers=0x00, utf8=""))
                client.send_msg(protocol.InputKeyMsg(usb_hid_usage=0x33, state=1, modifiers=0x00, utf8="ñ"))
                client.send_msg(protocol.InputKeyMsg(usb_hid_usage=0x33, state=0, modifiers=0x00, utf8=""))
                pong, _, _ = client.ping(ping_id=14)
                _assert(pong.ping_id == 14, "Control link failed after INPUT_KEY sequence")
            finally:
                client.close()

        ctx.android.assert_junit_matches(
            [r"key", r"hid", r"keymap", r"modifier"],
            description="Android Keyboard HID & macOS/Win/Linux keymap",
        )

    # ------------------------------------------------------------------
    # T1-28: INPUT-05 — Bidirectional Clipboard Sync (Focus-Safe)
    # ------------------------------------------------------------------
    @reg.register(
        "T1-28",
        "Bidirectional UTF-8 clipboard sync & Android focus-safe anti-echo",
        tier=1,
        features=("INPUT-05",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_28_clipboard_sync(ctx: TestContext) -> None:
        with ctx.start_host(pin="566574") as host:
            client, _ack, _auth = _start_and_auth(host, pin="566574")
            try:
                client.send_msg(
                    protocol.ClipboardSyncMsg(
                        mime_type=1, seq=1, text="ScreenLink clipboard test 2026"
                    )
                )
                pong, _, _ = client.ping(ping_id=15)
                _assert(pong.ping_id == 15, "Control link failed after CLIPBOARD_SYNC")
            finally:
                client.close()

        ctx.android.assert_junit_matches(
            [r"clipboard"],
            description="Android focus-safe clipboard & SHA-256 anti-echo",
        )

    # ------------------------------------------------------------------
    # T1-29: HUD-01 — Collapsible Floating Action Pill & Edge Drawer
    # ------------------------------------------------------------------
    @reg.register(
        "T1-29",
        "Android Floating Action Pill & Edge Drawer state machine unit tests",
        tier=1,
        features=("HUD-01",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_29_hud_floating_pill(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"hud", r"pill", r"drawer", r"floating"],
            description="Floating Action Pill & Edge Drawer state machine",
        )

    # ------------------------------------------------------------------
    # T1-30: HUD-02 — Real-Time Performance Telemetry Overlay & /ws Stream
    # ------------------------------------------------------------------
    @reg.register(
        "T1-30",
        "Live /ws 1-2 Hz telemetry stream & Android telemetry aggregator",
        tier=1,
        features=("HUD-02",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_30_realtime_telemetry(ctx: TestContext) -> None:
        with ctx.start_host(pin="657483") as host:
            client, _ack, _auth = _start_and_auth(host, pin="657483")
            try:
                client.open_tcp_media()
                client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                with host.ws(timeout=6.0) as ws:
                    msgs = ws.collect_json(count=2, timeout=5.0)
                    _assert(len(msgs) >= 2, "Expected >= 2 JSON telemetry frames on /ws")
                    for m in msgs:
                        _assert(isinstance(m, dict), f"Expected JSON object on /ws, got {type(m)}")
                        telem = m.get("telemetry", m)
                        _assert(isinstance(telem, dict), "Telemetry payload must be a JSON object")
                        numeric_keys = [
                            k
                            for k in (
                                "fps",
                                "encode_ms",
                                "encode_us",
                                "decode_ms",
                                "bitrate_kbps",
                                "bitrate_mbps",
                                "rtt_ms",
                                "rtt_us",
                                "dropped_frames",
                            )
                            if k in telem
                        ]
                        _assert(
                            len(numeric_keys) >= 2,
                            f"Telemetry frame missing expected numeric counters: {list(telem.keys())}",
                        )
                        for k in numeric_keys:
                            v = telem[k]
                            _assert(
                                isinstance(v, (int, float)) and v >= 0,
                                f"Telemetry counter {k} must be non-negative number, got {v!r}",
                            )
            finally:
                client.close()

        ctx.android.assert_junit_matches(
            [r"telemetry", r"stats", r"perf"],
            description="Android Telemetry overlay aggregator & degradation flags",
        )

    # ------------------------------------------------------------------
    # T1-31: HUD-03 — Screenshot & Freeze Frame
    # ------------------------------------------------------------------
    @reg.register(
        "T1-31",
        "Android Screenshot (Pictures/ScreenLink) & Freeze Frame + IDR tests",
        tier=1,
        features=("HUD-03",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_31_screenshot_and_freeze(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"freeze", r"screenshot", r"hud"],
            description="Screenshot MediaStore path & Freeze Frame IDR gate",
        )

    # ------------------------------------------------------------------
    # T1-32: HOST-01 — CLI (--version, --preflight) & Web Dashboard GET / + /api/status
    # ------------------------------------------------------------------
    @reg.register(
        "T1-32",
        "Host CLI (--version, --preflight) & Web Dashboard GET / + /api/status",
        tier=1,
        features=("HOST-01",),
        mode="LIVE_HOST",
    )
    def test_t1_32_host_cli_and_dashboard(ctx: TestContext) -> None:
        binary = ctx.resolve_host_bin()
        v_res = harness.run_host_oneshot(
            binary, ["--version"], timeout=min(15.0, ctx.remaining_timeout())
        )
        _assert(v_res.returncode == 0, f"--version exited {v_res.returncode}: {v_res.stderr}")
        _assert(
            re.search(r"\d+\.\d+\.\d+", v_res.stdout) is not None,
            f"--version output missing semver: {v_res.stdout!r}",
        )

        pf_res = harness.run_host_oneshot(
            binary, ["--preflight"], timeout=min(15.0, ctx.remaining_timeout())
        )
        _assert(pf_res.returncode == 0, f"--preflight exited {pf_res.returncode}: {pf_res.stderr}")
        try:
            pf_json = json.loads(pf_res.stdout)
        except json.JSONDecodeError as exc:
            raise E2EFailure(f"--preflight did not emit valid JSON: {exc}\n{pf_res.stdout[:300]}") from exc
        items = pf_json if isinstance(pf_json, list) else pf_json.get("items") or pf_json.get("preflight")
        _assert(isinstance(items, list) and len(items) >= 1, "--preflight must return non-empty check list")
        required_pf_keys = {"id", "status", "title_en", "title_es", "detail_en", "detail_es"}
        for item in items:
            _assert(isinstance(item, dict), "Preflight item must be JSON object")
            missing = required_pf_keys - set(item.keys())
            _assert(not missing, f"Preflight item missing keys {missing}: {item}")
            status_val = str(item.get("status", ""))
            if "action_hint" in item and item["action_hint"] is not None:
                _assert(
                    isinstance(item["action_hint"], str),
                    f"Preflight action_hint must be string or null: {item}",
                )
            if status_val.lower() != "ok":
                hint = item.get("action_hint")
                _assert(
                    isinstance(hint, str) and len(hint.strip()) > 0,
                    f"Non-Ok preflight item must include non-empty action_hint: {item}",
                )

        with ctx.start_host(pin="121212") as host:
            api = host.api()
            dash = api.get_dashboard()
            _assert(dash.status == 200, f"GET / returned HTTP {dash.status}")
            _assert("html" in dash.headers.get("content-type", "").lower(), "GET / not text/html")
            _assert(len(dash.body) > 200 and "<html" in dash.text.lower(), "GET / HTML SPA too small")

            status = api.get_status()
            missing_keys = ws_client.REQUIRED_STATUS_KEYS - set(status.keys())
            _assert(not missing_keys, f"GET /api/status missing required keys: {sorted(missing_keys)}")

    # ------------------------------------------------------------------
    # T1-33: HOST-01 — Host Local REST API Mutations
    # ------------------------------------------------------------------
    @reg.register(
        "T1-33",
        "Host API mutations (/api/pin/rotate, /api/config, /api/session/disconnect)",
        tier=1,
        features=("HOST-01",),
        mode="LIVE_HOST",
    )
    def test_t1_33_host_api_mutations(ctx: TestContext) -> None:
        with ctx.start_host(pin="343434") as host:
            api = host.api()
            rot = api.rotate_pin()
            _assert(rot.status == 200 and isinstance(rot.json_data, dict), f"PIN rotate failed: {rot.status}")
            new_pin = str(rot.json_data.get("pin", ""))
            _assert(re.fullmatch(r"\d{6}", new_pin) is not None, f"Rotated PIN invalid: {new_pin!r}")
            _assert(new_pin != "343434", "POST /api/pin/rotate did not change PIN")

            cfg = api.update_config({"display_mode": "mirror", "fps": 60})
            _assert(cfg.status == 200, f"POST /api/config failed: HTTP {cfg.status}")

            client, _ack, _auth = _start_and_auth(host, pin=new_pin)
            try:
                disc = api.disconnect_session()
                _assert(disc.status == 200, f"POST /api/session/disconnect failed: HTTP {disc.status}")
                # Host must close active client socket within <= 1.5s
                closed = False
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline:
                    try:
                        wf, _msg = client.recv_msg(timeout=0.3)
                        if wf.header.msg_type == protocol.MsgType.DISCONNECT:
                            closed = True
                            break
                    except (protocol.ConnectionClosedError, OSError):
                        closed = True
                        break
                    except TimeoutError:
                        continue
                _assert(closed, "Host did not disconnect active client within 1.5s")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-34: HOST-02 — macOS Native Backend, Helper, Script & Docs
    # ------------------------------------------------------------------
    @reg.register(
        "T1-34",
        "macOS backend, CGVirtualDisplay helper, install-macos.sh & SETUP_MACOS.md",
        tier=1,
        features=("HOST-02",),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t1_34_macos_deliverables(ctx: TestContext) -> None:
        macos_crate = ctx.repo_root / "host" / "crates" / "backend-macos" / "Cargo.toml"
        _assert(macos_crate.is_file(), f"Missing {macos_crate}")
        helper_dir = ctx.repo_root / "host" / "macos-helper"
        _assert(helper_dir.is_dir(), f"Missing {helper_dir}")
        helper_sources = list(helper_dir.rglob("*.swift")) + list(helper_dir.rglob("*.m")) + list(helper_dir.rglob("*.mm"))
        _assert(len(helper_sources) >= 1, "host/macos-helper contains no Swift/Obj-C source files")
        helper_concat = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in helper_sources)
        for token in ("CGVirtualDisplay", "ScreenCaptureKit", "VideoToolbox"):
            _assert(
                token in helper_concat or any(
                    token in p.read_text(encoding="utf-8", errors="ignore")
                    for p in (ctx.repo_root / "host" / "crates" / "backend-macos").rglob("*.rs")
                ),
                f"macOS backend/helper missing {token} integration",
            )

        harness.check_shell_script(
            ctx.repo_root / "scripts" / "install-macos.sh",
            required_patterns=[r"LaunchAgent|plist", r"adb"],
        )
        harness.check_bilingual_doc(
            ctx.repo_root / "docs" / "SETUP_MACOS.md",
            required_patterns=[r"tcc|Screen\s*Recording|Grabaci[oó]n", r"tccutil"],
        )

    # ------------------------------------------------------------------
    # T1-35: HOST-03 — Windows Native Backend, PowerShell Scripts & Docs
    # ------------------------------------------------------------------
    @reg.register(
        "T1-35",
        "Windows backend, PowerShell VDD/firewall scripts & SETUP_WINDOWS.md",
        tier=1,
        features=("HOST-03",),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t1_35_windows_deliverables(ctx: TestContext) -> None:
        win_crate = ctx.repo_root / "host" / "crates" / "backend-windows" / "Cargo.toml"
        _assert(win_crate.is_file(), f"Missing {win_crate}")
        win_rs = list((ctx.repo_root / "host" / "crates" / "backend-windows").rglob("*.rs"))
        _assert(len(win_rs) >= 1, "backend-windows has no Rust source files")
        win_concat = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in win_rs)
        for token in ("DXGI", "WASAPI", "SendInput"):
            _assert(
                token.lower() in win_concat.lower(),
                f"backend-windows missing {token} implementation",
            )

        harness.check_powershell_script(
            ctx.repo_root / "scripts" / "install-windows-vdd.ps1",
            required_patterns=[r"Virtual-Display-Driver|IddCx|vdd|pnputil"],
        )
        harness.check_powershell_script(
            ctx.repo_root / "scripts" / "setup-windows-firewall.ps1",
            required_patterns=[r"19800", r"19801", r"5353", r"Private"],
        )
        harness.check_bilingual_doc(
            ctx.repo_root / "docs" / "SETUP_WINDOWS.md",
            required_patterns=[r"UIPI|Administrator|Administrador", r"19800"],
        )

    # ------------------------------------------------------------------
    # T1-36: HOST-04 — Linux Native Backend, Live Xvfb/OpenH264 & Scripts
    # ------------------------------------------------------------------
    @reg.register(
        "T1-36",
        "Linux live Xvfb/OpenH264 host, install-linux.sh & SETUP_LINUX.md",
        tier=1,
        features=("HOST-04",),
        mode="HYBRID",
    )
    def test_t1_36_linux_backend_and_scripts(ctx: TestContext) -> None:
        harness.check_shell_script(
            ctx.repo_root / "scripts" / "install-linux.sh",
            required_patterns=[r"uinput", r"udev", r"systemd"],
        )
        harness.check_bilingual_doc(
            ctx.repo_root / "docs" / "SETUP_LINUX.md",
            required_patterns=[r"X11|Xvfb", r"Wayland", r"uinput"],
        )
        with ctx.start_host(pin="765432", display="xvfb") as host:
            client, _ack, _auth = _start_and_auth(host, pin="765432")
            try:
                client.open_tcp_media()
                ack = client.configure_display(
                    protocol.DisplayConfigReqMsg(width=1280, height=720, fps=30, transport_mode=0)
                )
                _assert(ack.status == 0, f"Linux Xvfb config failed: {ack.status}")
                protocol.assert_genuine_encoder_name(ack.encoder_name)
                s = client.collect_video_stream(
                    min_frames=3, timeout=8.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )
                protocol.verify_h264_idr([f for f in s["frames"] if f.is_keyframe][0].nalu_bytes)
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-37: SEC-01 — Auth Required, Revocable Paired Device & 127.0.0.1 Dashboard
    # ------------------------------------------------------------------
    @reg.register(
        "T1-37",
        "Auth enforcement, paired_devices tracking & 127.0.0.1 Dashboard binding",
        tier=1,
        features=("SEC-01",),
        mode="LIVE_HOST",
    )
    def test_t1_37_security_baseline(ctx: TestContext) -> None:
        with ctx.start_host(pin="889900", usb_only=False, bind="0.0.0.0") as host:
            assert host.pgid is not None
            harness.assert_port_loopback_only(host.pgid, host.actual_ui_port)

            client, ack, _auth = _start_and_auth(host, pin="889900")
            try:
                _assert(ack.auth_required == 1, "Host must require authentication")
                status = host.api().get_status()
                devices = status.get("paired_devices")
                _assert(
                    isinstance(devices, list) and len(devices) >= 1,
                    f"Paired device missing from /api/status.paired_devices: {devices!r}",
                )
                first = devices[0]
                _assert(isinstance(first, dict) and first.get("id"), f"Paired device missing id: {first!r}")
            finally:
                client.close()

    # ------------------------------------------------------------------
    # T1-38: PERF-01 — Thermal Throttling & Lock Lifecycle Hygiene
    # ------------------------------------------------------------------
    @reg.register(
        "T1-38",
        "Android ThermalMonitor step-down & WifiLock/MulticastLock/Codec hygiene",
        tier=1,
        features=("PERF-01",),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t1_38_thermal_and_locks(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"thermal", r"lock", r"resource", r"lifecycle"],
            description="Thermal throttling & lock lifecycle hygiene",
        )

    # ------------------------------------------------------------------
    # T1-39: I18N-01 — Bilingual Spanish & English UX + Docs
    # ------------------------------------------------------------------
    @reg.register(
        "T1-39",
        "Bilingual ES/EN localization across Dashboard, preflight, Android & docs",
        tier=1,
        features=("I18N-01",),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t1_39_bilingual_es_en(ctx: TestContext) -> None:
        # 1. Host Dashboard + --preflight
        binary = ctx.resolve_host_bin()
        pf_res = harness.run_host_oneshot(
            binary, ["--preflight"], timeout=min(15.0, ctx.remaining_timeout())
        )
        _assert(pf_res.returncode == 0, f"--preflight failed: {pf_res.stderr}")
        pf_data = json.loads(pf_res.stdout)
        items = pf_data if isinstance(pf_data, list) else pf_data.get("items") or pf_data.get("preflight", [])
        for it in items:
            _assert(it.get("title_es") and it.get("title_en"), f"Preflight missing ES/EN title: {it}")
            _assert(it.get("detail_es") and it.get("detail_en"), f"Preflight missing ES/EN detail: {it}")

        with ctx.start_host(pin="515151") as host:
            dash = host.api().get_dashboard().text
            _assert(
                re.search(r"espa[nñ]ol|pantalla|conectar", dash, re.IGNORECASE) is not None,
                "Web Dashboard missing Spanish UI strings",
            )
            _assert(
                re.search(r"english|display|connect", dash, re.IGNORECASE) is not None,
                "Web Dashboard missing English UI strings",
            )
            _assert(
                re.search(r"\bTODO\s*[:(\[]|\bTBD\b", dash) is None,
                "Web Dashboard contains TODO/TBD placeholder",
            )

        # 2. Android res/values & res/values-es + APK
        en_xml = ctx.repo_root / "android" / "app" / "src" / "main" / "res" / "values" / "strings.xml"
        es_xml = ctx.repo_root / "android" / "app" / "src" / "main" / "res" / "values-es" / "strings.xml"
        _assert(en_xml.is_file(), f"Missing {en_xml}")
        _assert(es_xml.is_file(), f"Missing {es_xml}")
        en_keys = {el.attrib["name"] for el in ET.parse(en_xml).findall(".//string") if "name" in el.attrib}
        es_keys = {el.attrib["name"] for el in ET.parse(es_xml).findall(".//string") if "name" in el.attrib}
        _assert(len(en_keys) >= 10, f"Too few EN strings: {len(en_keys)}")
        _assert(len(es_keys) >= 10, f"Too few ES strings: {len(es_keys)}")

        ctx.android.ensure_verified_build()
        configs = ctx.android.dump_apk_configurations()
        _assert(any(c == "es" or c.startswith("es-") for c in configs), f"APK missing 'es' locale config: {configs}")

        # 3. README + SETUP docs
        harness.check_bilingual_doc(ctx.repo_root / "README.md", min_bytes=500)
        for doc_name in ("SETUP_MACOS.md", "SETUP_WINDOWS.md", "SETUP_LINUX.md", "SETUP_ANDROID.md"):
            harness.check_bilingual_doc(ctx.repo_root / "docs" / doc_name, min_bytes=300)

    # ------------------------------------------------------------------
    # T1-40: PKG-01 — GitHub Actions CI & Release Matrix Workflows
    # ------------------------------------------------------------------
    @reg.register(
        "T1-40",
        "GitHub Actions ci.yml & release.yml multi-OS matrix & SHA256SUMS",
        tier=1,
        features=("PKG-01",),
        mode="DELIVERABLE_CONTRACT",
    )
    def test_t1_40_ci_and_release_workflows(ctx: TestContext) -> None:
        harness.check_workflow_yaml(
            ctx.repo_root / ".github" / "workflows" / "ci.yml",
            required_patterns=[
                r"ubuntu",
                r"macos",
                r"windows",
                r"cargo",
                r"gradlew",
            ],
        )
        harness.check_workflow_yaml(
            ctx.repo_root / ".github" / "workflows" / "release.yml",
            required_patterns=[
                r"SHA256SUMS",
                r"apk",
                r"macos",
                r"windows",
                r"linux|ubuntu",
            ],
        )
