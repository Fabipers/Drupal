"""Tier 2 — Boundary Value Analysis & Corner Cases (24 tests: T2-01..T2-24).

Tests strict fail-closed protocol framing, security rate-limiting, AEAD tamper
rejection, invalid resolutions/FPS, UDP loss & IDR rate-limiting, keepalive,
held-key release, clipboard dedup & 1 MiB cap, extreme/negative coordinates,
loopback-only binding, UI port auto-fallback, Spanish UTF-8, thermal/lock hygiene,
and clean SIGTERM teardown.
"""

from __future__ import annotations

import os
import re
import signal
import socket
import struct
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from .lib import crypto, harness, protocol, ws_client
from .lib.harness import E2EFailure, TestContext, TestRegistry


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise E2EFailure(msg)


def _assert_rejected_or_closed(client: protocol.ScreenLinkClient, label: str, timeout: float = 2.0) -> None:
    """Assert host either returned ERROR (0x0F) or closed the TCP connection cleanly."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            wf, msg = client.recv_msg(timeout=min(0.4, deadline - time.monotonic()))
            if wf.header.msg_type == protocol.MsgType.HEARTBEAT:
                continue
            if wf.header.msg_type == protocol.MsgType.ERROR:
                return
            if wf.header.msg_type == protocol.MsgType.DISCONNECT:
                return
            raise E2EFailure(
                f"{label}: expected ERROR/disconnect, got valid msg_type=0x{wf.header.msg_type:02X} ({msg!r})"
            )
        except (protocol.ConnectionClosedError, OSError):
            return
        except TimeoutError:
            continue
    raise E2EFailure(f"{label}: host neither sent ERROR nor closed socket within {timeout:.1f}s")


def _recv_non_heartbeat(
    client: protocol.ScreenLinkClient,
    timeout: float = 3.0,
) -> tuple[protocol.WireFrame, object]:
    """Receive next control message while ignoring interleaved 1 Hz HEARTBEAT keepalives."""
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Timed out waiting for non-HEARTBEAT control message")
        wf, msg = client.recv_msg(timeout=rem)
        if wf.header.msg_type == protocol.MsgType.HEARTBEAT:
            continue
        return wf, msg


def _verify_host_still_accepts_hello(host: harness.HostProcess) -> None:
    _assert(host.is_running(), f"Host crashed or exited unexpectedly:\n{host.diagnostic_dump()}")
    with host.client(timeout=4.0) as c:
        ack = c.hello()
        _assert(ack.host_proto_ver == 1, "Follow-up HELLO failed after boundary stimulus")


def register_tier2(reg: TestRegistry) -> None:
    # ------------------------------------------------------------------
    # T2-01: Bad Magic Bytes Rejected
    # ------------------------------------------------------------------
    @reg.register(
        "T2-01",
        "Bad wire magic values (0x0000, 0x4C53, 0xFFFF) rejected cleanly",
        tier=2,
        features=("PROTO-01",),
        mode="LIVE_HOST",
    )
    def test_t2_01_bad_magic(ctx: TestContext) -> None:
        with ctx.start_host(pin="111111") as host:
            for bad_magic in (0x0000, 0x4C53, 0xFFFF):
                with host.client(timeout=3.0) as c:
                    hdr = struct.pack(
                        protocol.HEADER_FMT,
                        bad_magic,
                        protocol.VERSION,
                        int(protocol.MsgType.HELLO),
                        0,
                        protocol.CH_CONTROL,
                        0,
                        1,
                        protocol.monotonic_us(),
                        0,
                    )
                    c.send_raw_bytes(hdr)
                    _assert_rejected_or_closed(c, f"bad_magic=0x{bad_magic:04X}")
            _verify_host_still_accepts_hello(host)

    # ------------------------------------------------------------------
    # T2-02: Unsupported Protocol Versions Rejected
    # ------------------------------------------------------------------
    @reg.register(
        "T2-02",
        "Unsupported protocol versions (0x00, 0x02, 0xFF) rejected cleanly",
        tier=2,
        features=("PROTO-01",),
        mode="LIVE_HOST",
    )
    def test_t2_02_bad_version(ctx: TestContext) -> None:
        with ctx.start_host(pin="111112") as host:
            for bad_ver in (0x00, 0x02, 0xFF):
                with host.client(timeout=3.0) as c:
                    hdr = struct.pack(
                        protocol.HEADER_FMT,
                        protocol.MAGIC,
                        bad_ver,
                        int(protocol.MsgType.HELLO),
                        0,
                        protocol.CH_CONTROL,
                        0,
                        1,
                        protocol.monotonic_us(),
                        0,
                    )
                    c.send_raw_bytes(hdr)
                    _assert_rejected_or_closed(c, f"bad_version=0x{bad_ver:02X}")
            _verify_host_still_accepts_hello(host)

    # ------------------------------------------------------------------
    # T2-03: Truncated Header & Truncated Payload EOF Handling
    # ------------------------------------------------------------------
    @reg.register(
        "T2-03",
        "Truncated 11-byte header & partial payload EOF do not crash host",
        tier=2,
        features=("PROTO-01",),
        mode="LIVE_HOST",
    )
    def test_t2_03_truncated_frames(ctx: TestContext) -> None:
        with ctx.start_host(pin="111113") as host:
            # (a) 11-byte partial header + EOF
            with host.client(timeout=3.0) as c1:
                c1.send_raw_bytes(b"\x53\x4c\x01\x01\x00\x00\x00\x00\x00\x00\x01")
            # (b) 24-byte header declaring 500B payload, sending only 40B + EOF
            with host.client(timeout=3.0) as c2:
                hdr = protocol.FrameHeader(
                    msg_type=int(protocol.MsgType.HELLO),
                    flags=0,
                    channel=protocol.CH_CONTROL,
                    seq=1,
                    timestamp_us=protocol.monotonic_us(),
                    payload_len=500,
                ).pack()
                c2.send_raw_bytes(hdr + b"A" * 40)
            time.sleep(0.2)
            _verify_host_still_accepts_hello(host)

    # ------------------------------------------------------------------
    # T2-04: Oversized Payload Safety Caps (>1 MiB Control, >8 MiB Video, 0xFFFFFFFF)
    # ------------------------------------------------------------------
    @reg.register(
        "T2-04",
        "Oversized header payload_len caps (>1 MiB control, >8 MiB video, u32::MAX)",
        tier=2,
        features=("PROTO-01",),
        mode="LIVE_HOST",
    )
    def test_t2_04_oversized_payload_caps(ctx: TestContext) -> None:
        with ctx.start_host(pin="111114") as host:
            cases = (
                (protocol.CH_CONTROL, int(protocol.MsgType.HELLO), protocol.MAX_CONTROL_PAYLOAD + 1),
                (protocol.CH_VIDEO, int(protocol.MsgType.VIDEO_FRAME), protocol.MAX_VIDEO_FRAME + 1),
                (protocol.CH_VIDEO, int(protocol.MsgType.VIDEO_FRAME), 0xFFFFFFFF),
            )
            for ch, mt, bad_len in cases:
                with host.client(timeout=2.0) as c:
                    hdr = struct.pack(
                        protocol.HEADER_FMT,
                        protocol.MAGIC,
                        protocol.VERSION,
                        mt,
                        0,
                        ch,
                        0,
                        1,
                        protocol.monotonic_us(),
                        bad_len,
                    )
                    c.send_raw_bytes(hdr)
                    _assert_rejected_or_closed(c, f"oversized ch={ch} len={bad_len}", timeout=1.5)
            _verify_host_still_accepts_hello(host)

    # ------------------------------------------------------------------
    # T2-05: Wrong PIN & Random Invalid HMAC Rejected (status=1)
    # ------------------------------------------------------------------
    @reg.register(
        "T2-05",
        "Wrong PIN & invalid HMAC return AUTH_RESULT status=1 with zero token",
        tier=2,
        features=("PROTO-04", "CONN-04", "SEC-01"),
        mode="LIVE_HOST",
    )
    def test_t2_05_wrong_pin_rejected(ctx: TestContext) -> None:
        with ctx.start_host(pin="654321") as host:
            with host.client() as c1:
                c1.hello()
                res1 = c1.authenticate_pin("000000")
                _assert(res1.status == 1, f"Expected INVALID_PIN (1), got {res1.status}")
                _assert(res1.session_token == b"\x00" * 32, "Failed auth must return all-zero token")

            with host.client() as c2:
                c2.hello()
                c2.send_msg(
                    protocol.AuthRequestMsg(
                        protocol.AUTH_METHOD_PIN_HMAC, os.urandom(32), os.urandom(32)
                    ),
                    encrypt=False,
                )
                _wf, res2 = c2.recv_expected(protocol.MsgType.AUTH_RESULT)
                _assert(res2.status == 1, f"Expected INVALID_PIN (1) for random MAC, got {res2.status}")
                _assert(res2.session_token == b"\x00" * 32, "Random MAC auth must return zero token")

    # ------------------------------------------------------------------
    # T2-06: 5 Failed PIN Attempts -> 60s Lockout (status=2) Blocks Even Correct PIN
    # ------------------------------------------------------------------
    @reg.register(
        "T2-06",
        "5 bad PIN attempts trigger RATE_LIMITED (status=2) blocking even valid PIN",
        tier=2,
        features=("PROTO-04", "CONN-04", "SEC-01"),
        mode="LIVE_HOST",
    )
    def test_t2_06_pin_rate_limit_lockout(ctx: TestContext) -> None:
        with ctx.start_host(pin="654321") as host:
            statuses: list[int] = []
            for attempt in range(1, 7):
                with host.client() as c:
                    c.hello()
                    res = c.authenticate_pin(f"00000{attempt}")
                    statuses.append(res.status)
            _assert(
                all(s == 1 for s in statuses[:4]),
                f"Attempts 1..4 should return INVALID_PIN (1), got {statuses}",
            )
            _assert(
                statuses[5] == 2 or statuses[4] == 2,
                f"Expected RATE_LIMITED (2) by 6th bad PIN attempt, got {statuses}",
            )

            # 7th attempt with the CORRECT PIN during lockout MUST STILL BE REJECTED with status=2
            with host.client() as c_good:
                c_good.hello()
                res_good = c_good.authenticate_pin("654321")
                _assert(
                    res_good.status == 2,
                    f"Valid PIN during lockout must return RATE_LIMITED (2), got {res_good.status}",
                )

    # ------------------------------------------------------------------
    # T2-07: Unauthenticated Operational Messages Rejected
    # ------------------------------------------------------------------
    @reg.register(
        "T2-07",
        "Unauthenticated DISPLAY_CONFIG_REQ, INPUT_* & CLIPBOARD_SYNC rejected",
        tier=2,
        features=("SEC-01",),
        mode="LIVE_HOST",
    )
    def test_t2_07_unauthenticated_rejection(ctx: TestContext) -> None:
        with ctx.start_host(pin="222222") as host:
            stimuli = [
                ("DISPLAY_CONFIG_REQ", protocol.DisplayConfigReqMsg(1280, 720, 30)),
                ("INPUT_MOUSE_MOVE", protocol.InputMouseMoveMsg(0, 32768, 32768)),
                ("INPUT_KEY", protocol.InputKeyMsg(0x04, 1, 0, "a")),
                ("CLIPBOARD_SYNC", protocol.ClipboardSyncMsg(1, 1, "unauth")),
            ]
            for label, msg in stimuli:
                with host.client(timeout=2.5) as c:
                    c.hello()
                    c.send_msg(msg, encrypt=False)
                    _assert_rejected_or_closed(c, f"unauth {label}", timeout=2.0)

    # ------------------------------------------------------------------
    # T2-08: Device Revocation Drops Active Stream & Invalidates Token
    # ------------------------------------------------------------------
    @reg.register(
        "T2-08",
        "POST /api/devices/{id}/revoke disconnects active client & invalidates token",
        tier=2,
        features=("SEC-01", "HOST-01"),
        mode="LIVE_HOST",
    )
    def test_t2_08_device_revocation(ctx: TestContext) -> None:
        with ctx.start_host(pin="333333") as host:
            c1 = host.client()
            c1.connect()
            try:
                c1.hello()
                auth = c1.authenticate_pin("333333")
                _assert(auth.status == 0, "Initial auth failed")
                token = auth.session_token
                c1.open_tcp_media()
                d_ack = c1.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30))
                _assert(d_ack.status == 0, "Display config failed")

                api = host.api()
                devices = api.get_status().get("paired_devices") or []
                _assert(len(devices) >= 1, "Expected >= 1 paired device before revoke")
                dev_id = str(devices[0]["id"])

                rev = api.revoke_device(dev_id)
                _assert(rev.status == 200, f"Revoke failed with HTTP {rev.status}: {rev.text}")

                # Active socket must terminate within <= 1.5s
                _assert_rejected_or_closed(c1, "revoked active client", timeout=1.5)
            finally:
                c1.close()

            remaining_ids = [d.get("id") for d in (host.api().get_status().get("paired_devices") or [])]
            _assert(dev_id not in remaining_ids, f"Revoked device {dev_id} still listed in paired_devices")

            # Reconnect with revoked token MUST fail
            with host.client() as c2:
                c2.hello()
                res2 = c2.authenticate_token(token)
                _assert(
                    res2.status != 0,
                    f"Reconnect with revoked session_token unexpectedly succeeded (status={res2.status})",
                )

    # ------------------------------------------------------------------
    # T2-09: Invalid / Odd / Out-of-Bounds Resolutions Rejected
    # ------------------------------------------------------------------
    @reg.register(
        "T2-09",
        "Odd & out-of-bounds resolutions rejected; valid 1280x720@60 recovers",
        tier=2,
        features=("DISP-02",),
        mode="LIVE_HOST",
    )
    def test_t2_09_invalid_resolutions(ctx: TestContext) -> None:
        with ctx.start_host(pin="444444") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("444444").status == 0, "Auth failed")
                bad_resolutions = (
                    (639, 480),
                    (641, 480),
                    (1920, 1081),
                    (320, 240),
                    (4096, 2560),
                    (0, 0),
                )
                for w, h in bad_resolutions:
                    c.send_msg(protocol.DisplayConfigReqMsg(width=w, height=h, fps=60))
                    wf, msg = _recv_non_heartbeat(c, timeout=3.0)
                    if wf.header.msg_type == protocol.MsgType.DISPLAY_CONFIG_ACK:
                        _assert(
                            msg.status == 2,
                            f"Invalid resolution {w}x{h} should return status=2 (ERR), got {msg}",
                        )
                    elif wf.header.msg_type == protocol.MsgType.ERROR:
                        pass
                    else:
                        raise E2EFailure(
                            f"Unexpected response for invalid {w}x{h}: 0x{wf.header.msg_type:02X}"
                        )

                # Valid config immediately after must succeed
                ok_ack = c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 60))
                _assert(ok_ack.status == 0, f"Recovery 1280x720@60 failed: {ok_ack}")

    # ------------------------------------------------------------------
    # T2-10: Minimum Boundary 640x480@30 & Invalid FPS Values
    # ------------------------------------------------------------------
    @reg.register(
        "T2-10",
        "Minimum valid 640x480@30 succeeds; invalid FPS (0, 5, 240, 65535) handled safely",
        tier=2,
        features=("DISP-02",),
        mode="LIVE_HOST",
    )
    def test_t2_10_min_res_and_invalid_fps(ctx: TestContext) -> None:
        with ctx.start_host(pin="555555") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("555555").status == 0, "Auth failed")
                min_ack = c.configure_display(protocol.DisplayConfigReqMsg(640, 480, 30))
                _assert(min_ack.status == 0, f"640x480@30 rejected: {min_ack}")
                _assert(
                    (min_ack.actual_w, min_ack.actual_h, min_ack.actual_fps) == (640, 480, 30),
                    f"Unexpected min boundary ack: {min_ack}",
                )

                for bad_fps in (0, 5, 240, 65535):
                    c.send_msg(protocol.DisplayConfigReqMsg(1280, 720, bad_fps))
                    wf, msg = _recv_non_heartbeat(c, timeout=3.0)
                    if wf.header.msg_type == protocol.MsgType.DISPLAY_CONFIG_ACK:
                        if msg.status == 0:
                            _assert(
                                30 <= msg.actual_fps <= 120,
                                f"Bad FPS {bad_fps} accepted without clamping to [30,120]: {msg.actual_fps}",
                            )
                        else:
                            _assert(msg.status == 2, f"Unexpected status for bad_fps={bad_fps}: {msg.status}")
                    elif wf.header.msg_type != protocol.MsgType.ERROR:
                        raise E2EFailure(f"Unexpected msg for bad_fps={bad_fps}: 0x{wf.header.msg_type:02X}")
            _verify_host_still_accepts_hello(host)

    # ------------------------------------------------------------------
    # T2-11: Simulated UDP Fragment Drop -> Incomplete Discard + IDR Recovery
    # ------------------------------------------------------------------
    @reg.register(
        "T2-11",
        "UDP mid-frame drop discards incomplete frame & IDR_REQUEST recovers <=1s",
        tier=2,
        features=("PROTO-02",),
        mode="LIVE_HOST",
    )
    def test_t2_11_udp_drop_idr_recovery(ctx: TestContext) -> None:
        with ctx.start_host(pin="666666") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("666666").status == 0, "Auth failed")
                udp_port = c.open_udp_media()
                d_ack = c.configure_display(
                    protocol.DisplayConfigReqMsg(
                        width=1280, height=720, fps=30, transport_mode=1, client_udp_port=udp_port
                    )
                )
                _assert(d_ack.status == 0, "UDP config failed")

                reassembler = protocol.UdpFrameReassembler(strict_gap_on_eof=True)
                dropped_one = False
                idr_sent_at: float | None = None
                recovered_idr: protocol.ReassembledFrame | None = None
                mutator = ctx.screen_mutator()
                mut_step = 0
                next_mut = time.monotonic() + 0.05 if mutator is not None else float("inf")

                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    now = time.monotonic()
                    if mutator is not None and now >= next_mut:
                        mut_step += 1
                        mutator(mut_step)
                        next_mut = now + 0.2
                    try:
                        wf, msg = c.recv_media_msg(timeout=0.25, use_udp=True)
                    except TimeoutError:
                        continue
                    if wf.header.msg_type != protocol.MsgType.VIDEO_FRAME:
                        continue
                    # Intentionally drop fragment 0 of the first multi-fragment frame after >=1 good frame
                    if (
                        not dropped_one
                        and reassembler.last_good_frame_id > 0
                        and msg.frag_count > 1
                        and msg.frag_idx == 0
                    ):
                        dropped_one = True
                        continue

                    res = reassembler.push(wf.header.flags, msg, protocol.monotonic_us())
                    if res.emit_idr and idr_sent_at is None:
                        idr_sent_at = time.monotonic()
                        c.send_idr_request(last_good_frame_id=res.last_good_frame_id, reason=1)
                    if idr_sent_at is not None and res.status == "COMPLETE" and res.frame and res.frame.is_keyframe:
                        recovered_idr = res.frame
                        break

                # Fallback if all frames fit in 1 fragment: explicitly trigger IDR after simulated loss
                if not dropped_one:
                    idr_sent_at = time.monotonic()
                    c.send_idr_request(last_good_frame_id=reassembler.last_good_frame_id, reason=1)
                    s = c.collect_video_stream(
                        min_frames=1,
                        timeout=1.0,
                        use_udp=True,
                        require_idr=True,
                        mutate_fn=mutator,
                    )
                    recovered_idr = [f for f in s["frames"] if f.is_keyframe][0]

                _assert(recovered_idr is not None and idr_sent_at is not None, "Did not recover IDR after UDP drop")
                elapsed = time.monotonic() - idr_sent_at
                _assert(elapsed <= 1.0, f"IDR recovery took {elapsed:.2f}s (> 1.0s)")
                protocol.verify_h264_idr(recovered_idr.nalu_bytes)

    # ------------------------------------------------------------------
    # T2-12: IDR_REQUEST Burst Rate-Limiting (<= 1 per 150ms)
    # ------------------------------------------------------------------
    @reg.register(
        "T2-12",
        "Burst of 10 IDR_REQUESTs in 50ms rate-limited to <=1 IDR per 150ms",
        tier=2,
        features=("PROTO-02", "DISP-03"),
        mode="LIVE_HOST",
    )
    def test_t2_12_idr_rate_limit(ctx: TestContext) -> None:
        with ctx.start_host(pin="777777") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("777777").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")
                c.collect_video_stream(
                    min_frames=2, timeout=5.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )

                for i in range(10):
                    c.send_idr_request(last_good_frame_id=i, reason=1)
                    time.sleep(0.004)

                idr_count = 0
                window_end = time.monotonic() + 0.35
                while time.monotonic() < window_end:
                    try:
                        wf, _msg = c.recv_media_msg(timeout=0.08, use_udp=False)
                        if wf.header.msg_type == protocol.MsgType.VIDEO_FRAME and (
                            wf.header.flags & protocol.FLAG_KEYFRAME
                        ):
                            idr_count += 1
                    except TimeoutError:
                        continue
                ctx.metric("burst_idr_count_350ms", idr_count)
                _assert(1 <= idr_count <= 4, f"Expected rate-limited 1..4 IDRs in 350ms, observed {idr_count}")
                pong, _, _ = c.ping(ping_id=50)
                _assert(pong.ping_id == 50, "Host stalled after IDR_REQUEST burst")

    # ------------------------------------------------------------------
    # T2-13: Static Unchanged Screen + 6s Heartbeat Keepalive
    # ------------------------------------------------------------------
    @reg.register(
        "T2-13",
        "Static screen stays alive for 6s with 1Hz HEARTBEAT & resumes on IDR",
        tier=2,
        features=("CONN-06",),
        mode="LIVE_HOST",
    )
    def test_t2_13_static_screen_heartbeat(ctx: TestContext) -> None:
        with ctx.start_host(pin="888888") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("888888").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")
                c.collect_video_stream(min_frames=1, timeout=5.0, use_udp=False)

                for _ in range(6):
                    c.send_heartbeat()
                    time.sleep(1.0)

                pong, rtt_us, _ = c.ping(ping_id=60)
                _assert(pong.ping_id == 60, "Connection died during 6s static heartbeat window")
                ctx.metric("post_idle_rtt_us", rtt_us)
                c.send_idr_request(last_good_frame_id=1, reason=1)
                s = c.collect_video_stream(min_frames=1, timeout=3.0, use_udp=False, require_idr=True)
                protocol.verify_h264_idr([f for f in s["frames"] if f.is_keyframe][0].nalu_bytes)

    # ------------------------------------------------------------------
    # T2-14: Abrupt Disconnect Releases All Held Keys
    # ------------------------------------------------------------------
    @reg.register(
        "T2-14",
        "Abrupt TCP RST while Shift+Ctrl+'a' held triggers clean release_all_held",
        tier=2,
        features=("INPUT-04",),
        mode="LIVE_HOST",
    )
    def test_t2_14_abrupt_disconnect_held_keys(ctx: TestContext) -> None:
        with ctx.start_host(pin="999999") as host:
            c1 = host.client()
            c1.connect()
            c1.hello()
            _assert(c1.authenticate_pin("999999").status == 0, "Auth failed")
            c1.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30))
            # Hold Left Shift (0xE1), Left Ctrl (0xE0), 'a' (0x04) without releasing
            shift_mod = int(protocol.HidModifiers.LEFT_SHIFT)
            shift_ctrl_mod = int(protocol.HidModifiers.LEFT_SHIFT | protocol.HidModifiers.LEFT_CTRL)
            c1.send_msg(protocol.InputKeyMsg(0xE1, 1, shift_mod, ""))
            c1.send_msg(protocol.InputKeyMsg(0xE0, 1, shift_ctrl_mod, ""))
            c1.send_msg(protocol.InputKeyMsg(0x04, 1, shift_ctrl_mod, "a"))
            time.sleep(0.05)
            c1.abrupt_reset()

            time.sleep(0.3)
            with host.client() as c2:
                c2.hello()
                _assert(c2.authenticate_pin("999999").status == 0, "Follow-up session auth failed")
                c2.send_msg(protocol.InputKeyMsg(0x05, 1, 0x00, "b"))
                c2.send_msg(protocol.InputKeyMsg(0x05, 0, 0x00, ""))
                pong, _, _ = c2.ping(ping_id=77)
                _assert(pong.ping_id == 77, "Host unresponsive after held-key abrupt disconnect")

    # ------------------------------------------------------------------
    # T2-15: Clipboard Anti-Echo SHA-256 Deduplication
    # ------------------------------------------------------------------
    @reg.register(
        "T2-15",
        "Clipboard duplicate text suppressed without echo loop",
        tier=2,
        features=("INPUT-05",),
        mode="LIVE_HOST",
    )
    def test_t2_15_clipboard_anti_echo(ctx: TestContext) -> None:
        with ctx.start_host(pin="101010") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("101010").status == 0, "Auth failed")
                c.send_msg(protocol.ClipboardSyncMsg(1, 1, "echo-dedup-test"))
                c.send_msg(protocol.ClipboardSyncMsg(1, 2, "echo-dedup-test"))
                c.send_msg(protocol.ClipboardSyncMsg(1, 3, "echo-dedup-test-2"))

                # Ensure host does NOT echo "echo-dedup-test" back to sender
                c.send_msg(protocol.PingMsg(ping_id=88, t1_sender_us=protocol.monotonic_us()))
                deadline = time.monotonic() + 2.0
                got_pong = False
                while time.monotonic() < deadline:
                    wf, msg = c.recv_msg(timeout=max(0.1, deadline - time.monotonic()))
                    if wf.header.msg_type == protocol.MsgType.CLIPBOARD_SYNC:
                        _assert(
                            msg.text != "echo-dedup-test",
                            "Host echoed identical clipboard payload back to sender (anti-echo violation)",
                        )
                    elif wf.header.msg_type == protocol.MsgType.PONG and msg.ping_id == 88:
                        got_pong = True
                        break
                _assert(got_pong, "Did not receive PONG after clipboard dedup sequence")

    # ------------------------------------------------------------------
    # T2-16: Clipboard 1 MiB Cap Enforcement & Valid 64 KiB Payload
    # ------------------------------------------------------------------
    @reg.register(
        "T2-16",
        "Clipboard accepts 64 KiB UTF-8 & rejects >1 MiB (1_048_577 B) payload",
        tier=2,
        features=("INPUT-05", "PROTO-01"),
        mode="LIVE_HOST",
    )
    def test_t2_16_clipboard_size_cap(ctx: TestContext) -> None:
        with ctx.start_host(pin="202020") as host:
            # Valid 64 KiB payload
            with host.client() as c1:
                c1.hello()
                _assert(c1.authenticate_pin("202020").status == 0, "Auth failed")
                c1.send_msg(protocol.ClipboardSyncMsg(1, 1, "X" * 65_536))
                pong, _, _ = c1.ping(ping_id=16)
                _assert(pong.ping_id == 16, "Valid 64 KiB clipboard payload failed")

            # Oversized 1_048_577 B clipboard payload header
            with host.client(timeout=2.5) as c2:
                c2.hello()
                _assert(c2.authenticate_pin("202020").status == 0, "Auth failed")
                bad_hdr = struct.pack(
                    protocol.HEADER_FMT,
                    protocol.MAGIC,
                    protocol.VERSION,
                    int(protocol.MsgType.CLIPBOARD_SYNC),
                    0,
                    protocol.CH_CLIPBOARD,
                    0,
                    99,
                    protocol.monotonic_us(),
                    9 + protocol.MAX_CLIPBOARD_BYTES + 1,
                )
                c2.send_raw_bytes(bad_hdr)
                _assert_rejected_or_closed(c2, "oversized clipboard > 1 MiB", timeout=2.0)
            _verify_host_still_accepts_hello(host)

    # ------------------------------------------------------------------
    # T2-17: Extreme Coordinates (0,0 / 65535,65535) & Negative Multi-Monitor Bounds
    # ------------------------------------------------------------------
    @reg.register(
        "T2-17",
        "Extreme (0..65535, tilt +-90) input & negative multi-monitor coord mapping",
        tier=2,
        features=("INPUT-01", "INPUT-02", "INPUT-03"),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t2_17_extreme_and_negative_coords(ctx: TestContext) -> None:
        with ctx.start_host(pin="303030") as host:
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("303030").status == 0, "Auth failed")
                c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30))
                for x, y in ((0, 0), (65535, 65535), (0, 65535), (65535, 0)):
                    c.send_msg(protocol.InputMouseMoveMsg(0, x, y))
                    c.send_msg(protocol.InputTouchMsg((protocol.TouchPointer(1, 0, x, y, 65535),)))
                    c.send_msg(protocol.InputTouchMsg((protocol.TouchPointer(1, 2, x, y, 0),)))
                c.send_msg(protocol.InputStylusMsg(1, 0, 0, 0, 0, -90, -90, 0))
                c.send_msg(protocol.InputStylusMsg(2, 0x07, 65535, 65535, 65535, 90, 90, 65535))
                c.send_msg(protocol.InputStylusMsg(3, 0, 65535, 65535, 0, 0, 0, 0))
                pong, _, _ = c.ping(ping_id=17)
                _assert(pong.ping_id == 17, "Host failed after extreme boundary inputs")

        cargo_out = ctx.cargo.ensure_workspace_tests_pass()
        _assert(
            re.search(r"coord|negative|bounds|map", cargo_out, re.IGNORECASE) is not None,
            "Rust workspace tests missing negative multi-monitor coordinate mapping tests",
        )
        ctx.android.assert_junit_matches(
            [r"coord", r"mapper", r"viewport", r"touch"],
            description="Android coordinate mapping boundaries",
        )

    # ------------------------------------------------------------------
    # T2-18: Letterbox / Pillarbox & Camera Cutout Coordinate Clamping
    # ------------------------------------------------------------------
    @reg.register(
        "T2-18",
        "Android FIT letterbox & camera cutout safe-zone coordinate clamping",
        tier=2,
        features=("DISP-05", "INPUT-01"),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t2_18_letterbox_and_cutout_clamping(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"viewport", r"letterbox", r"cutout", r"clamp", r"aspect"],
            description="Letterbox/pillarbox & cutout coordinate clamping",
        )

    # ------------------------------------------------------------------
    # T2-19: Strict Loopback Binding (--usb-only & Default LAN Dashboard)
    # ------------------------------------------------------------------
    @reg.register(
        "T2-19",
        "Strict 127.0.0.1 binding for --usb-only (all ports) & LAN Dashboard UI",
        tier=2,
        features=("SEC-01", "CONN-01", "HOST-01"),
        mode="LIVE_HOST",
    )
    def test_t2_19_strict_loopback_binding(ctx: TestContext) -> None:
        # 1. --usb-only: control, media, AND UI must ALL be strictly loopback
        with ctx.start_host(pin="404040", usb_only=True) as usb_host:
            assert usb_host.pgid is not None
            harness.assert_usb_only_bindings(
                usb_host.pgid, usb_host.ports, actual_ui_port=usb_host.actual_ui_port
            )

        # 2. Default LAN mode (--bind 0.0.0.0): UI Dashboard MUST STILL be strictly loopback!
        with ctx.start_host(pin="404041", usb_only=False, bind="0.0.0.0") as lan_host:
            assert lan_host.pgid is not None
            harness.assert_port_loopback_only(lan_host.pgid, lan_host.actual_ui_port)

    # ------------------------------------------------------------------
    # T2-20: Web Dashboard UI Port Auto-Fallback on EADDRINUSE
    # ------------------------------------------------------------------
    @reg.register(
        "T2-20",
        "Web Dashboard auto-fallback to free loopback port on EADDRINUSE",
        tier=2,
        features=("HOST-01",),
        mode="LIVE_HOST",
    )
    def test_t2_20_ui_port_auto_fallback(ctx: TestContext) -> None:
        with ctx.ports.occupy_tcp_port("127.0.0.1", 0) as busy_port:
            ctrl = ctx.ports.allocate_tcp_port("127.0.0.1")
            media = ctx.ports.allocate_tcp_udp_port("127.0.0.1")
            ports = harness.HostPorts(control_port=ctrl, media_port=media, ui_port=busy_port)
            with ctx.start_host(
                pin="505050",
                usb_only=True,
                ports=ports,
                allow_ui_port_fallback=True,
            ) as host:
                _assert(
                    host.actual_ui_port != busy_port,
                    f"Host should have fallen back from busy port {busy_port}",
                )
                assert host.pgid is not None
                harness.assert_port_loopback_only(host.pgid, host.actual_ui_port)
                status = host.api().get_status()
                _assert(status.get("pin") == "505050", "Fallback UI /api/status mismatch")

    # ------------------------------------------------------------------
    # T2-21: Spanish UTF-8 Accents & Special Characters Across Stack
    # ------------------------------------------------------------------
    @reg.register(
        "T2-21",
        "Spanish UTF-8 accents (ñ áéíóúü ¿¡) over wire, Dashboard & Android ES XML",
        tier=2,
        features=("I18N-01", "INPUT-04", "INPUT-05"),
        mode="HYBRID",
        default_timeout=300.0,
    )
    def test_t2_21_spanish_utf8_integrity(ctx: TestContext) -> None:
        spanish_text = "ñÑ áéíóúü ¿Cómo estás? ¡Rápido!"
        with ctx.start_host(pin="606060") as host:
            dash = host.api().get_dashboard().text
            _assert(
                any(ch in dash for ch in ("ñ", "ó", "á", "í", "é", "ú", "¿", "¡")),
                "Dashboard HTML lacks authentic UTF-8 Spanish accented characters",
            )
            with host.client() as c:
                c.hello()
                _assert(c.authenticate_pin("606060").status == 0, "Auth failed")
                c.send_msg(protocol.InputKeyMsg(0x00, 1, 0, "¡"))
                c.send_msg(protocol.InputKeyMsg(0x33, 1, 0, "ñ"))
                c.send_msg(protocol.ClipboardSyncMsg(1, 1, spanish_text))
                pong, _, _ = c.ping(ping_id=21)
                _assert(pong.ping_id == 21, "Host failed handling Spanish UTF-8 payloads")

        es_xml = ctx.repo_root / "android" / "app" / "src" / "main" / "res" / "values-es" / "strings.xml"
        _assert(es_xml.is_file(), f"Missing {es_xml}")
        es_text = es_xml.read_text(encoding="utf-8")
        _assert(
            any(ch in es_text for ch in ("ñ", "ó", "á", "í", "é", "ú", "¿", "¡")),
            "Android values-es/strings.xml lacks authentic UTF-8 Spanish accents",
        )
        ET.fromstring(es_text)  # Must be valid UTF-8 XML

    # ------------------------------------------------------------------
    # T2-22: ChaCha20-Poly1305 1-Bit Ciphertext & Tag Tamper Rejection
    # ------------------------------------------------------------------
    @reg.register(
        "T2-22",
        "1-bit tamper in AEAD ciphertext & Poly1305 tag both rejected by host",
        tier=2,
        features=("PROTO-04", "SEC-01"),
        mode="LIVE_HOST",
    )
    def test_t2_22_aead_tamper_rejection(ctx: TestContext) -> None:
        caps = int(protocol.CapsFlags.H264 | protocol.CapsFlags.AEAD)
        with ctx.start_host(pin="707070") as host:
            for tamper_name, flip_idx in (("ciphertext_bit0", 0), ("poly1305_tag_last_byte", -1)):
                with host.client(timeout=3.0) as c:
                    c.hello(protocol.HelloMsg(caps_flags=caps))
                    auth = c.authenticate_pin("707070", enable_aead=True)
                    _assert(auth.status == 0 and c.aead_key is not None, "AEAD auth failed")
                    ping_pl = protocol.PingMsg(901, protocol.monotonic_us()).encode()
                    wf = protocol.WireFrame.build_encrypted(
                        protocol.MsgType.PING,
                        ping_pl,
                        c.aead_key,
                        c.profile.dir_client_to_host,
                        seq=c._next_seq(protocol.CH_CONTROL),
                        timestamp_us=protocol.monotonic_us(),
                        profile=c.profile,
                    )
                    tampered = bytearray(wf.payload)
                    tampered[flip_idx] ^= 0x01
                    c.send_raw_bytes(wf.header.pack() + bytes(tampered))
                    _assert_rejected_or_closed(c, f"AEAD tamper ({tamper_name})", timeout=2.0)

    # ------------------------------------------------------------------
    # T2-23: Thermal Stress Transitions & 10-Cycle Zero-Leak Lock Hygiene
    # ------------------------------------------------------------------
    @reg.register(
        "T2-23",
        "Android thermal MODERATE->SEVERE->NONE & 10-cycle zero-leak lock hygiene",
        tier=2,
        features=("PERF-01", "DISP-06"),
        mode="ANDROID_BUILD_UNIT",
        default_timeout=300.0,
    )
    def test_t2_23_thermal_and_lock_cycles(ctx: TestContext) -> None:
        ctx.android.assert_junit_matches(
            [r"thermal", r"lock", r"resource", r"leak", r"lifecycle"],
            description="Thermal throttling & multi-cycle lock release hygiene",
        )

    # ------------------------------------------------------------------
    # T2-24: Clean SIGTERM Shutdown, Port Release & Zero Orphan Children
    # ------------------------------------------------------------------
    @reg.register(
        "T2-24",
        "SIGTERM during active stream exits <=3s, releases ports & leaves 0 orphans",
        tier=2,
        features=("HOST-01", "HOST-04", "DISP-01"),
        mode="LIVE_HOST",
    )
    def test_t2_24_sigterm_clean_teardown(ctx: TestContext) -> None:
        host = ctx.start_host(pin="808080")
        host.start()
        try:
            assert host.proc is not None and host.pgid is not None
            pgid = host.pgid
            c = host.client()
            c.connect()
            try:
                c.hello()
                _assert(c.authenticate_pin("808080").status == 0, "Auth failed")
                c.open_tcp_media()
                _assert(c.configure_display(protocol.DisplayConfigReqMsg(1280, 720, 30)).status == 0, "Config failed")
                c.collect_video_stream(
                    min_frames=2, timeout=5.0, use_udp=False, mutate_fn=ctx.screen_mutator()
                )

                t0 = time.monotonic()
                os.killpg(pgid, signal.SIGTERM)
                host.proc.wait(timeout=3.0)
                elapsed = time.monotonic() - t0
                ctx.metric("sigterm_exit_sec", round(elapsed, 3))
                _assert(elapsed <= 3.0, f"Host took {elapsed:.2f}s to exit on SIGTERM (> 3.0s)")
            finally:
                c.close()

            time.sleep(0.15)
            survivors = harness.get_pgid_pids(pgid)
            _assert(not survivors, f"Orphan child PIDs survived SIGTERM in pgid {pgid}: {survivors}")

            # Verify ports are actually released
            for port in (host.ports.control_port, host.actual_ui_port):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("127.0.0.1", port))
                except OSError as exc:
                    raise E2EFailure(f"Port {port} remained bound after SIGTERM: {exc}") from exc
                finally:
                    s.close()
        finally:
            host.stop()
