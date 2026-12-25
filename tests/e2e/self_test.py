"""Independent Self-Test Suite (20 tests: ST-01..ST-20).

Verifies the pure-Python E2E library & process harness without requiring
`screenlink-host` or Android build outputs:
- All 7 official RFC 8439 & RFC 5869 test vectors + tamper rejection
- ScreenLink v1 24-byte header + all 24 canonical message codecs + safety caps
- ITU-T Annex-B H.264/HEVC parser & AVCC->Annex-B converter
- UDP fragmentation/reassembly/loss/IDR rate-limit/P-frame suppression
- NTP 4-timestamp RTT/offset & AIMD ABR state machine
- RFC 6455 WebSocket loopback server (coalesced post-101 bytes, fragmented frames, Ping->Pong, Close)
- Linux /proc/net/* loopback vs 0.0.0.0 detection
- PortAllocator dual-TCP+UDP collision avoidance
- HostProcess fail-fast & process-group cleanup on hanging stub with child `sleep`
- Fail-closed missing binary & static validators
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import socket
import stat
import struct
import threading
import time
from pathlib import Path

from .lib import crypto, harness, protocol, ws_client
from .lib.harness import E2EFailure, TestContext, TestRegistry


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise E2EFailure(msg)


def _assert_raises(exc_type: type[BaseException], fn, msg: str) -> None:
    try:
        fn()
    except exc_type:
        return
    except Exception as other:  # noqa: BLE001
        raise E2EFailure(f"{msg}: expected {exc_type.__name__}, got {type(other).__name__}: {other}") from other
    raise E2EFailure(f"{msg}: did not raise {exc_type.__name__}")


def register_self_tests(reg: TestRegistry) -> None:
    # ------------------------------------------------------------------
    # ST-01: RFC 8439 §2.3.2 ChaCha20 Block Function
    # ------------------------------------------------------------------
    @reg.register(
        "ST-01",
        "RFC 8439 §2.3.2 ChaCha20 64-byte block function vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_01_rfc8439_block(ctx: TestContext) -> None:
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a00000000")
        expected = bytes.fromhex(
            "10f1e7e4d13b5915500fdd1fa32071c4"
            "c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2"
            "b5129cd1de164eb9cbd083e8a2503c4e"
        )
        actual = crypto.chacha20_block(key, 1, nonce)
        _assert(actual == expected, f"RFC 8439 §2.3.2 mismatch: {actual.hex()}")

    # ------------------------------------------------------------------
    # ST-02: RFC 8439 §2.4.2 ChaCha20 Stream Encryption
    # ------------------------------------------------------------------
    @reg.register(
        "ST-02",
        "RFC 8439 §2.4.2 ChaCha20 stream encryption vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_02_rfc8439_stream(ctx: TestContext) -> None:
        key = bytes(range(32))
        nonce = bytes.fromhex("000000000000004a00000000")
        pt = (
            b"Ladies and Gentlemen of the class of '99: If I could offer you "
            b"only one tip for the future, sunscreen would be it."
        )
        expected = bytes.fromhex(
            "6e2e359a2568f98041ba0728dd0d6981"
            "e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b357"
            "1639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e"
            "52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42"
            "874d"
        )
        ct = crypto.chacha20_xor(key, 1, nonce, pt)
        _assert(ct == expected, "RFC 8439 §2.4.2 ciphertext mismatch")
        _assert(crypto.chacha20_xor(key, 1, nonce, ct) == pt, "ChaCha20 decrypt roundtrip failed")
        _assert_raises(
            ValueError,
            lambda: crypto.chacha20_xor(key, 0x1_0000_0000, nonce, b""),
            "chacha20_xor must reject out-of-range initial_counter even on empty input",
        )

    # ------------------------------------------------------------------
    # ST-03: RFC 8439 §2.5.2 Poly1305 MAC
    # ------------------------------------------------------------------
    @reg.register(
        "ST-03",
        "RFC 8439 §2.5.2 Poly1305 one-time MAC vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_03_rfc8439_poly1305(ctx: TestContext) -> None:
        otk = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        msg = b"Cryptographic Forum Research Group"
        expected = bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9")
        actual = crypto.poly1305_mac(msg, otk)
        _assert(actual == expected, f"RFC 8439 §2.5.2 Poly1305 mismatch: {actual.hex()}")

    # ------------------------------------------------------------------
    # ST-04: RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 + Tamper Rejection
    # ------------------------------------------------------------------
    @reg.register(
        "ST-04",
        "RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 vector & 1-bit tamper rejection",
        tier=0,
        features=("PROTO-04", "SEC-01"),
        mode="SELF_TEST",
    )
    def test_st_04_rfc8439_aead_and_tamper(ctx: TestContext) -> None:
        key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: If I could offer you "
            b"only one tip for the future, sunscreen would be it."
        )
        expected_ct = bytes.fromhex(
            "d31a8d34648e60db7b86afbc53ef7ec2"
            "a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b"
            "1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58"
            "fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b"
            "6116"
        )
        expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

        ct, tag = crypto.chacha20_poly1305_encrypt_detached(key, nonce, pt, aad)
        _assert(ct == expected_ct, "RFC 8439 §2.8.2 ciphertext mismatch")
        _assert(tag == expected_tag, f"RFC 8439 §2.8.2 tag mismatch: {tag.hex()}")

        sealed = ct + tag
        _assert(crypto.chacha20_poly1305_decrypt(key, nonce, sealed, aad) == pt, "AEAD decrypt mismatch")

        # Negative fail-closed tamper checks
        bad_ct = bytearray(sealed)
        bad_ct[0] ^= 0x01
        _assert_raises(crypto.AeadAuthError, lambda: crypto.chacha20_poly1305_decrypt(key, nonce, bytes(bad_ct), aad), "ciphertext tamper")

        bad_tag = bytearray(sealed)
        bad_tag[-1] ^= 0x80
        _assert_raises(crypto.AeadAuthError, lambda: crypto.chacha20_poly1305_decrypt(key, nonce, bytes(bad_tag), aad), "tag tamper")

        bad_aad = bytearray(aad)
        bad_aad[0] ^= 0x01
        _assert_raises(crypto.AeadAuthError, lambda: crypto.chacha20_poly1305_decrypt(key, nonce, sealed, bytes(bad_aad)), "AAD tamper")

        bad_nonce = bytearray(nonce)
        bad_nonce[-1] ^= 0x01
        _assert_raises(crypto.AeadAuthError, lambda: crypto.chacha20_poly1305_decrypt(key, bytes(bad_nonce), sealed, aad), "nonce tamper")

        bad_key = bytearray(key)
        bad_key[0] ^= 0x01
        _assert_raises(crypto.AeadAuthError, lambda: crypto.chacha20_poly1305_decrypt(bytes(bad_key), nonce, sealed, aad), "key tamper")

    # ------------------------------------------------------------------
    # ST-05: RFC 5869 Appendix A.1 HKDF-SHA256
    # ------------------------------------------------------------------
    @reg.register(
        "ST-05",
        "RFC 5869 Appendix A.1 Basic HKDF-SHA256 vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_05_rfc5869_a1(ctx: TestContext) -> None:
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        prk = crypto.hkdf_extract(salt, ikm)
        okm = crypto.hkdf_expand(prk, info, 42)
        _assert(
            prk == bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
            "RFC 5869 A.1 PRK mismatch",
        )
        _assert(
            okm == bytes.fromhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            "RFC 5869 A.1 OKM mismatch",
        )

    # ------------------------------------------------------------------
    # ST-06: RFC 5869 Appendix A.2 HKDF-SHA256 Longer Inputs/Outputs
    # ------------------------------------------------------------------
    @reg.register(
        "ST-06",
        "RFC 5869 Appendix A.2 Longer Inputs/Outputs HKDF-SHA256 vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_06_rfc5869_a2(ctx: TestContext) -> None:
        ikm = bytes(range(0x00, 0x50))
        salt = bytes(range(0x60, 0xB0))
        info = bytes(range(0xB0, 0x100))
        prk = crypto.hkdf_extract(salt, ikm)
        okm = crypto.hkdf_sha256(ikm, salt, info, 82)
        _assert(
            prk == bytes.fromhex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"),
            "RFC 5869 A.2 PRK mismatch",
        )
        _assert(
            okm
            == bytes.fromhex(
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                "cc30c58179ec3e87c14c01d5c1f3434f1d87"
            ),
            "RFC 5869 A.2 OKM mismatch",
        )

    # ------------------------------------------------------------------
    # ST-07: RFC 5869 Appendix A.3 HKDF-SHA256 Zero-Length Salt & Info
    # ------------------------------------------------------------------
    @reg.register(
        "ST-07",
        "RFC 5869 Appendix A.3 Zero-Length Salt & Info HKDF-SHA256 vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_07_rfc5869_a3(ctx: TestContext) -> None:
        ikm = bytes.fromhex("0b" * 22)
        prk = crypto.hkdf_extract(b"", ikm)
        okm = crypto.hkdf_sha256(ikm, b"", b"", 42)
        _assert(
            prk == bytes.fromhex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"),
            "RFC 5869 A.3 PRK mismatch",
        )
        _assert(
            okm == bytes.fromhex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
            "RFC 5869 A.3 OKM mismatch",
        )

    # ------------------------------------------------------------------
    # ST-08: ScreenLink PIN HMAC + AEAD WireFrame Roundtrip
    # ------------------------------------------------------------------
    @reg.register(
        "ST-08",
        "ScreenLink v1 PIN HMAC, AEAD nonce/key & WireFrame encrypt/decrypt",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_08_screenlink_crypto_roundtrip(ctx: TestContext) -> None:
        sn = bytes(range(32))
        cn = bytes(range(32, 64))
        mac = crypto.compute_pin_hmac("482913", sn, cn)
        _assert(crypto.verify_pin_hmac("482913", sn, cn, mac), "Valid PIN HMAC failed verify")
        _assert(not crypto.verify_pin_hmac("482914", sn, cn, mac), "Wrong PIN unexpectedly verified")

        prof = crypto.CryptoProfile()
        _assert(
            prof.dir_host_to_client == 0 and prof.dir_client_to_host == 1,
            f"Canonical CryptoProfile direction mismatch: {prof}",
        )
        key = crypto.derive_aead_key("482913", sn, cn, profile=prof)
        nonce_c2h = crypto.build_aead_nonce(protocol.CH_CONTROL, 7, prof.dir_client_to_host)
        _assert(nonce_c2h == bytes.fromhex("000000000000000700000001"), f"Unexpected c2h nonce: {nonce_c2h.hex()}")
        nonce_h2c = crypto.build_aead_nonce(protocol.CH_CONTROL, 7, prof.dir_host_to_client)
        _assert(nonce_h2c == bytes.fromhex("000000000000000700000000"), f"Unexpected h2c nonce: {nonce_h2c.hex()}")

        pt = protocol.PingMsg(ping_id=99, t1_sender_us=123456789).encode()
        wf = protocol.WireFrame.build_encrypted(
            protocol.MsgType.PING,
            pt,
            key,
            prof.dir_client_to_host,
            seq=7,
            timestamp_us=999999,
            profile=prof,
        )
        wire = wf.encode()
        decoded = protocol.WireFrame.decode(wire)
        _assert(decoded.header.flags & protocol.FLAG_ENCRYPTED, "Missing FLAG_ENCRYPTED")
        _assert(decoded.decrypt_payload(key, prof.dir_client_to_host, prof) == pt, "Decrypted payload mismatch")

    # ------------------------------------------------------------------
    # ST-09: CryptoProfile.load_from_public_spec Fail-Closed Verification
    # ------------------------------------------------------------------
    @reg.register(
        "ST-09",
        "CryptoProfile.load_from_public_spec discovers valid profile & fails closed on bad vector",
        tier=0,
        features=("PROTO-04",),
        mode="SELF_TEST",
    )
    def test_st_09_crypto_profile_public_spec(ctx: TestContext) -> None:
        vec_dir = ctx.tmp_dir / "protocol" / "vectors"
        vec_dir.mkdir(parents=True)
        prof = crypto.CryptoProfile(
            hkdf_info=b"screenlink-aead",
            dir_client_to_host=1,
            dir_host_to_client=2,
            aad_mode="header_24",
        )
        sn = b"\x11" * 32
        cn = b"\x22" * 32
        key = crypto.derive_aead_key("654321", sn, cn, profile=prof)
        pt = protocol.PingMsg(1, 500).encode()
        wf = protocol.WireFrame.build_encrypted(
            protocol.MsgType.PING, pt, key, prof.dir_client_to_host, seq=3, profile=prof
        )
        raw = wf.encode()
        (vec_dir / "enc_ping.bin").write_bytes(raw)
        manifest = {
            "vectors": [
                {
                    "name": "enc_ping",
                    "file": "enc_ping.bin",
                    "encrypted": True,
                    "pin": "654321",
                    "session_nonce_hex": sn.hex(),
                    "client_nonce_hex": cn.hex(),
                    "plaintext_hex": pt.hex(),
                    "direction": "c2h",
                }
            ]
        }
        (vec_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        loaded = crypto.CryptoProfile.load_from_public_spec(ctx.tmp_dir)
        _assert(loaded.source == "verified-golden-vector", f"Unexpected source: {loaded.source}")
        _assert(loaded.hkdf_info == b"screenlink-aead", f"Wrong discovered info: {loaded.hkdf_info!r}")
        _assert(loaded.aad_mode == "header_24", f"Wrong discovered aad_mode: {loaded.aad_mode}")

        # Corrupt tag -> must FAIL CLOSED with CryptoSpecError
        bad_raw = bytearray(raw)
        bad_raw[-1] ^= 0xFF
        (vec_dir / "enc_ping.bin").write_bytes(bytes(bad_raw))
        _assert_raises(
            crypto.CryptoSpecError,
            lambda: crypto.CryptoProfile.load_from_public_spec(ctx.tmp_dir),
            "Corrupted encrypted golden vector must fail closed",
        )

        # Canonical aead_packets schema with h2c (dir=0) & token c2h (dir=1)
        canon_root = ctx.tmp_dir / "canon"
        c_vec_dir = canon_root / "protocol" / "vectors"
        c_vec_dir.mkdir(parents=True)
        c_prof = crypto.CryptoProfile()  # canonical h2c=0, c2h=1, header_24, screenlink-v1-aead-key
        tok = b"\x55" * 32
        pt_hb = protocol.HeartbeatMsg(42000).encode()
        pt_hb_frame = protocol.WireFrame.build(protocol.MsgType.HEARTBEAT, pt_hb, seq=5).encode()
        (c_vec_dir / "hb.bin").write_bytes(pt_hb_frame)
        key_tok = crypto.derive_aead_key_from_secret(tok, sn, cn, profile=c_prof)
        enc_hb = protocol.WireFrame.build_encrypted(
            protocol.MsgType.HEARTBEAT, pt_hb, key_tok, c_prof.dir_client_to_host, seq=5, profile=c_prof
        ).encode()
        (c_vec_dir / "enc_hb_token_c2h.bin").write_bytes(enc_hb)
        c_manifest = {
            "aead_packets": [
                {
                    "id": "enc_hb_token_c2h",
                    "file": "enc_hb_token_c2h.bin",
                    "plaintext_file": "hb.bin",
                    "auth_method": 1,
                    "session_token_hex": tok.hex(),
                    "session_nonce_hex": sn.hex(),
                    "client_nonce_hex": cn.hex(),
                    "direction": 1,
                }
            ]
        }
        (c_vec_dir / "manifest.json").write_text(json.dumps(c_manifest), encoding="utf-8")
        c_loaded = crypto.CryptoProfile.load_from_public_spec(canon_root)
        _assert(
            c_loaded.source == "verified-golden-vector"
            and c_loaded.dir_client_to_host == 1
            and c_loaded.dir_host_to_client == 0,
            f"Canonical aead_packets profile discovery mismatch: {c_loaded}",
        )
        # Inverted direction pair must NOT decrypt logical c2h entry
        inv_prof = crypto.CryptoProfile(dir_client_to_host=0, dir_host_to_client=1)
        _assert(
            not crypto._profile_decrypts_all(
                inv_prof, [(c_manifest["aead_packets"][0], enc_hb, pt_hb)]
            ),
            "Inverted direction profile unexpectedly passed _profile_decrypts_all",
        )

    # ------------------------------------------------------------------
    # ST-10: All 24 Canonical Message Types Wire Roundtrip
    # ------------------------------------------------------------------
    @reg.register(
        "ST-10",
        "24-byte big-endian header & ALL 24 canonical message types roundtrip",
        tier=0,
        features=("PROTO-01",),
        mode="SELF_TEST",
    )
    def test_st_10_all_24_messages_roundtrip(ctx: TestContext) -> None:
        samples = [
            protocol.HelloMsg(1, int(protocol.CapsFlags.H264 | protocol.CapsFlags.AEAD), 2560, 1600, 120, 264, "TabS9"),
            protocol.HelloAckMsg(1, 0xFF, 3, 1, 19801, b"\xAA" * 32, "Desktop-Linux"),
            protocol.AuthRequestMsg(protocol.AUTH_METHOD_PIN_HMAC, b"\x11" * 32, b"\x22" * 32),
            protocol.AuthResultMsg(0, b"\x33" * 32),
            protocol.DisplayConfigReqMsg(1920, 1080, 60, 240, 1, 18000, 0, 0, 1, 1, 51234),
            protocol.DisplayConfigAckMsg(0, 1920, 1080, 60, 1, 18000, 0, "openh264"),
            protocol.PingMsg(42, 1_000_000),
            protocol.PongMsg(42, 1_000_000, 1_001_000, 1_001_100),
            protocol.HeartbeatMsg(987_654),
            protocol.DisconnectMsg(0),
            protocol.ErrorMsg(401, "Invalid PIN"),
            protocol.VideoConfigMsg(b"\x00\x00\x00\x01\x67\x42\x00\x1f\x00\x00\x00\x01\x68\xce\x3c\x80"),
            protocol.VideoFrameMsg(10, 0, 2, 500_000, 1800, b"\x00\x00\x00\x01\x65\x88\x84\x21"),
            protocol.IdrRequestMsg(9, 1),
            protocol.BitrateAdaptMsg(14_000, 5, 3200, 7500),
            protocol.AudioConfigMsg(1, 48000, 2, 480),
            protocol.AudioFrameMsg(250_000, 480, b"\x01\x02\x03\x04"),
            protocol.InputMouseMoveMsg(0, 32768, 16384),
            protocol.InputMouseBtnMsg(1, 1, 32768, 16384),
            protocol.InputMouseScrollMsg(-10, 120, 32768, 16384),
            protocol.InputKeyMsg(0x04, 1, int(protocol.HidModifiers.LEFT_SHIFT), "ñ"),
            protocol.InputTouchMsg((protocol.TouchPointer(1, 0, 1000, 2000, 30000), protocol.TouchPointer(2, 1, 5000, 6000, 40000))),
            protocol.InputStylusMsg(2, 0x03, 12345, 54321, 60000, -45, 30, 18000),
            protocol.ClipboardSyncMsg(1, 7, "¡Hola ScreenLink ñ!"),
        ]
        seen_types = {int(m.MSG_TYPE) for m in samples}
        _assert(len(seen_types) == 24, f"Expected all 24 unique message types, got {len(seen_types)}")

        for seq, msg in enumerate(samples, start=1):
            mt, payload = protocol.encode_message(msg)
            wf = protocol.WireFrame.build(mt, payload, seq=seq, timestamp_us=seq * 1000)
            raw = wf.encode()
            _assert(len(raw) == 24 + len(payload), "WireFrame total length mismatch")
            wf2 = protocol.WireFrame.decode(raw)
            msg2 = protocol.decode_message(wf2.header.msg_type, wf2.payload)
            _assert(msg2 == msg, f"Roundtrip mismatch for {type(msg).__name__}: {msg2} != {msg}")

        # Roundtrip TokenHmac (auth_method=1) and reject invalid auth_method=2
        tok_req = protocol.AuthRequestMsg(protocol.AUTH_METHOD_TOKEN_HMAC, b"\x44" * 32, b"\x55" * 32)
        tok_enc = tok_req.encode()
        _assert(len(tok_enc) == 65, f"AUTH_REQUEST must be 65B, got {len(tok_enc)}B")
        _assert(protocol.AuthRequestMsg.decode(tok_enc) == tok_req, "TokenHmac AUTH_REQUEST roundtrip failed")
        _assert_raises(
            protocol.ProtocolError,
            lambda: protocol.AuthRequestMsg(2, b"\x44" * 32, b"\x55" * 32).encode(),
            "Invalid auth_method=2 must fail encode",
        )

        # Also test relative mouse move signed i16
        rel = protocol.InputMouseMoveMsg(1, -320, 415)
        _assert(protocol.InputMouseMoveMsg.decode(rel.encode()) == rel, "Relative mouse move roundtrip failed")

    # ------------------------------------------------------------------
    # ST-11: Framing Safety Caps & Malformed Payload Rejections
    # ------------------------------------------------------------------
    @reg.register(
        "ST-11",
        "Fail-closed rejection of bad magic, bad version, oversized caps & truncation",
        tier=0,
        features=("PROTO-01",),
        mode="SELF_TEST",
    )
    def test_st_11_framing_rejections(ctx: TestContext) -> None:
        # Bad magic
        bad_m = struct.pack(protocol.HEADER_FMT, 0x4C53, 1, 1, 0, 0, 0, 0, 0, 0)
        _assert_raises(protocol.ProtocolError, lambda: protocol.FrameHeader.unpack(bad_m), "bad magic")
        # Bad version
        bad_v = struct.pack(protocol.HEADER_FMT, protocol.MAGIC, 2, 1, 0, 0, 0, 0, 0, 0)
        _assert_raises(protocol.ProtocolError, lambda: protocol.FrameHeader.unpack(bad_v), "bad version")
        # Oversized control > 1 MiB
        over_c = struct.pack(protocol.HEADER_FMT, protocol.MAGIC, 1, 1, 0, protocol.CH_CONTROL, 0, 0, 0, protocol.MAX_CONTROL_PAYLOAD + 1)
        _assert_raises(protocol.ProtocolError, lambda: protocol.FrameHeader.unpack(over_c), "oversized control")
        # Oversized video > 8 MiB
        over_v = struct.pack(protocol.HEADER_FMT, protocol.MAGIC, 1, 0x11, 0, protocol.CH_VIDEO, 0, 0, 0, protocol.MAX_VIDEO_FRAME + 1)
        _assert_raises(protocol.ProtocolError, lambda: protocol.FrameHeader.unpack(over_v), "oversized video")
        # Exact 1 MiB clipboard payload (1_048_576 B UTF-8 + 9 B sub-header = 1_048_585 B) MUST succeed
        exact_clip = struct.pack(
            protocol.HEADER_FMT,
            protocol.MAGIC,
            1,
            int(protocol.MsgType.CLIPBOARD_SYNC),
            0,
            protocol.CH_CLIPBOARD,
            0,
            0,
            0,
            protocol.MAX_CLIPBOARD_PAYLOAD,
        )
        protocol.FrameHeader.unpack(exact_clip)
        over_clip = struct.pack(
            protocol.HEADER_FMT,
            protocol.MAGIC,
            1,
            int(protocol.MsgType.CLIPBOARD_SYNC),
            0,
            protocol.CH_CLIPBOARD,
            0,
            0,
            0,
            protocol.MAX_CLIPBOARD_PAYLOAD + 1,
        )
        _assert_raises(protocol.ProtocolError, lambda: protocol.FrameHeader.unpack(over_clip), "oversized clipboard header")
        # Oversized clipboard > 1 MiB text
        _assert_raises(
            protocol.ProtocolError,
            lambda: protocol.ClipboardSyncMsg(1, 1, "A" * (protocol.MAX_CLIPBOARD_BYTES + 1)).encode(),
            "oversized clipboard",
        )
        # Truncated payload
        _assert_raises(protocol.ProtocolError, lambda: protocol.PingMsg.decode(b"\x00" * 5), "truncated PING")

    # ------------------------------------------------------------------
    # ST-12: ITU-T Annex-B (H.264 & HEVC) & AVCC->Annex-B Converter
    # ------------------------------------------------------------------
    @reg.register(
        "ST-12",
        "Annex-B H.264/HEVC NALU parser, forbidden_zero_bit rejection & AVCC conversion",
        tier=0,
        features=("PROTO-03",),
        mode="SELF_TEST",
    )
    def test_st_12_annex_b_and_avcc(ctx: TestContext) -> None:
        sps = b"\x67\x42\xc0\x1f\xd9\x01"
        pps = b"\x68\xce\x3c\x80"
        idr = b"\x65\x88\x84\x21\xaa\xbb"
        p_sl = b"\x41\x9a\x22\x33"
        # Mixed 4-byte & 3-byte start codes + trailing_zero_8bits before 4-byte start code
        stream = (
            b"\x00\x00\x00\x01" + sps
            + b"\x00\x00\x01" + pps
            + b"\x00\x00" + b"\x00\x00\x00\x01" + idr
            + b"\x00\x00\x01" + p_sl
        )
        nalus = protocol.parse_annex_b(stream, codec="h264")
        _assert([n.nal_unit_type for n in nalus] == [7, 8, 5, 1], f"Bad H.264 NALU types: {nalus}")
        _assert([n.start_code_len for n in nalus] == [4, 3, 4, 3], f"Start code len mismatch: {[n.start_code_len for n in nalus]}")
        _assert(nalus[1].data == pps, f"Trailing zeros not stripped cleanly: {nalus[1].data.hex()}")
        protocol.verify_h264_sps_pps(b"\x00\x00\x00\x01" + sps + b"\x00\x00\x00\x01" + pps)
        protocol.verify_h264_idr(b"\x00\x00\x00\x01" + idr)

        # forbidden_zero_bit=1 must fail
        _assert_raises(
            protocol.ProtocolError,
            lambda: protocol.parse_annex_b(b"\x00\x00\x00\x01\xe5\x00\x01", codec="h264"),
            "forbidden_zero_bit=1",
        )

        # HEVC VPS(32), SPS(33), PPS(34)
        hevc_vps = bytes([(32 << 1), 0x01, 0xAA])
        hevc_sps = bytes([(33 << 1), 0x01, 0xBB])
        hevc_pps = bytes([(34 << 1), 0x01, 0xCC])
        hevc_nalus = protocol.parse_annex_b(
            b"\x00\x00\x00\x01" + hevc_vps + b"\x00\x00\x00\x01" + hevc_sps + b"\x00\x00\x00\x01" + hevc_pps,
            codec="hevc",
        )
        _assert([n.nal_unit_type for n in hevc_nalus] == [32, 33, 34], "HEVC NALU types mismatch")

        # AVCC 4-byte length-prefixed -> Annex-B
        avcc = struct.pack("!I", len(sps)) + sps + struct.pack("!I", len(pps)) + pps
        converted = protocol.avcc_to_annex_b(avcc)
        _assert(converted == b"\x00\x00\x00\x01" + sps + b"\x00\x00\x00\x01" + pps, "AVCC conversion mismatch")

    # ------------------------------------------------------------------
    # ST-13: UDP Fragmentation, Out-of-Order Reassembly, Loss & IDR Rate-Limit
    # ------------------------------------------------------------------
    @reg.register(
        "ST-13",
        "UDP MTU<=1360 fragmentation, OOO reassembly, loss discard, 150ms IDR limit & recovery",
        tier=0,
        features=("PROTO-02",),
        mode="SELF_TEST",
    )
    def test_st_13_udp_fragmenter_and_reassembler(ctx: TestContext) -> None:
        payload = b"\x00\x00\x00\x01\x65" + bytes(range(256)) * 16  # 4101B
        frags = protocol.fragment_video_frame(1, 1000, 500, payload, is_keyframe=True, encrypted=False)
        _assert(len(frags) == 4, f"Expected 4 fragments, got {len(frags)}")
        for flags, vf in frags:
            _assert(
                protocol.HEADER_SIZE + len(vf.encode()) <= protocol.MAX_UDP_PAYLOAD,
                f"UDP datagram exceeded {protocol.MAX_UDP_PAYLOAD}B cap",
            )

        # Encrypted fragmentation respects 1360B total datagram cap INCLUDING 24B header & 16B tag
        enc_frags = protocol.fragment_video_frame(1, 1000, 500, payload, is_keyframe=True, encrypted=True)
        for _fl, vf in enc_frags:
            _assert(
                protocol.HEADER_SIZE + len(vf.encode()) + protocol.AEAD_TAG_LEN <= protocol.MAX_UDP_PAYLOAD,
                "Encrypted UDP datagram exceeded 1360B total cap",
            )

        # Out-of-order intra-frame reassembly
        r = protocol.UdpFrameReassembler(idr_rate_limit_us=150_000)
        order = [frags[2], frags[0], frags[3], frags[1]]
        res = None
        for fl, vf in order:
            res = r.push(fl, vf, now_us=1_000_000)
        _assert(res is not None and res.status == "COMPLETE" and res.frame is not None, "OOO reassembly failed")
        _assert(res.frame.nalu_bytes == payload, "Reassembled bytes differ from original")

        # Post-completion late duplicate fragment of frame 1 arriving while current_frame_id is None -> STALE
        dup_res = r.push(frags[0][0], frags[0][1], now_us=1_005_000)
        _assert(dup_res.status == "STALE", f"Post-completion duplicate fragment must be STALE, got {dup_res}")

        # Single-fragment loss on frame 2 -> frame 3 arrival triggers discard + emit_idr=True
        f2 = protocol.fragment_video_frame(2, 2000, 400, b"X" * 3000, is_keyframe=False)
        f3 = protocol.fragment_video_frame(3, 3000, 400, b"Y" * 1000, is_keyframe=False)
        r.push(f2[0][0], f2[0][1], now_us=1_050_000)
        # Drop f2[1] & f2[2]; push f3[0]
        loss_res = r.push(f3[0][0], f3[0][1], now_us=1_100_000)
        _assert(loss_res.status == "LOSS_DISCARDED" and loss_res.dropped_frame_id == 2, f"Expected LOSS_DISCARDED(2), got {loss_res}")
        _assert(loss_res.emit_idr is True, "First loss should emit IDR_REQUEST")

        # Another P-frame 50ms later is suppressed AND IDR is rate-limited (<150ms)
        f4 = protocol.fragment_video_frame(4, 4000, 400, b"Z" * 800, is_keyframe=False)
        sup = r.push(f4[0][0], f4[0][1], now_us=1_150_000)
        _assert(sup.status == "SUPPRESSED_AWAITING_IDR" and sup.emit_idr is False, f"Expected rate-limited suppression, got {sup}")

        # Next keyframe (frame 5) recovers cleanly
        f5 = protocol.fragment_video_frame(5, 5000, 400, b"\x00\x00\x00\x01\x65\x88\x84\x21", is_keyframe=True)
        rec = r.push(f5[0][0], f5[0][1], now_us=1_260_000)
        _assert(rec.status == "COMPLETE" and rec.frame is not None and rec.frame.is_keyframe, "Failed to recover on IDR")

    # ------------------------------------------------------------------
    # ST-14: NTP 4-Timestamp RTT/Offset & AIMD ABR Controller
    # ------------------------------------------------------------------
    @reg.register(
        "ST-14",
        "NTP 4-timestamp RTT/offset math & AIMD ABR state transitions",
        tier=0,
        features=("PROTO-05",),
        mode="SELF_TEST",
    )
    def test_st_14_ntp_and_aimd(ctx: TestContext) -> None:
        # Positive host clock skew (+5000us), true RTT=1000us, host processing=200us
        rtt, offset = protocol.compute_ntp_rtt_and_offset(1000, 6500, 6700, 2200)
        _assert(rtt == 1000, f"Expected RTT=1000, got {rtt}")
        _assert(offset == 5000, f"Expected offset=+5000, got {offset}")

        # Negative skew
        rtt2, off2 = protocol.compute_ntp_rtt_and_offset(10_000, 5_500, 5_600, 11_100)
        _assert(rtt2 == 1000 and off2 == -5000, f"Negative skew mismatch: {(rtt2, off2)}")

        _assert_raises(ValueError, lambda: protocol.compute_ntp_rtt_and_offset(2000, 1000, 1100, 1500), "t4 < t1")

        # AIMD Wi-Fi mode
        abr = protocol.AimdAbrController(initial_kbps=18_000)
        _assert(abr.update(packet_loss_permille=10, rtt_us=5_000) == 13_500, "Loss multiplicative decrease mismatch")
        _assert(abr.update(packet_loss_permille=0, rtt_us=20_000) == 10_125, "RTT multiplicative decrease mismatch")
        # Hold band (rtt=10ms)
        _assert(abr.update(packet_loss_permille=0, rtt_us=10_000) == 10_125, "Hold band changed bitrate")
        # 4 clean intervals -> +2000 kbps
        for _ in range(3):
            _assert(abr.update(0, 4_000) == 10_125, "Premature additive ramp")
        _assert(abr.update(0, 4_000) == 12_125, "4th clean interval did not ramp +2000 kbps")
        # Lower floor clamping
        for _ in range(15):
            abr.update(50, 30_000)
        _assert(abr.bitrate_kbps == 4_000, f"ABR did not clamp at 4000 kbps: {abr.bitrate_kbps}")

    # ------------------------------------------------------------------
    # ST-15: QR URI Parser, Clipboard SHA-256 Digest & Anti-Mock Encoder Guard
    # ------------------------------------------------------------------
    @reg.register(
        "ST-15",
        "QR URI parser, clipboard SHA-256 anti-echo digest & anti-mock encoder check",
        tier=0,
        features=("CONN-04", "INPUT-05", "DISP-03"),
        mode="SELF_TEST",
    )
    def test_st_15_qr_clipboard_encoder_helpers(ctx: TestContext) -> None:
        uri = "screenlink://pair?host=192.168.1.50&port=19800&pin=482913&fp=abcdef0123456789&name=MacBook%20Pro&os=macos"
        info = protocol.parse_qr_uri(uri)
        _assert(info.host == "192.168.1.50" and info.port == 19800 and info.pin == "482913", f"QR parse mismatch: {info}")
        _assert(info.name == "MacBook Pro" and info.os == "macos", f"QR decode mismatch: {info}")

        _assert_raises(protocol.ProtocolError, lambda: protocol.parse_qr_uri("extdisp://pair?host=1.2.3.4"), "bad QR scheme")
        _assert_raises(
            protocol.ProtocolError,
            lambda: protocol.parse_qr_uri("screenlink://pair?host=1.2.3.4&port=19800&pin=123&fp=abcd&name=x&os=linux"),
            "non-6-digit QR PIN",
        )
        _assert(
            protocol.clipboard_digest("hola ñ") == hashlib.sha256("hola ñ".encode("utf-8")).hexdigest(),
            "Clipboard SHA-256 mismatch",
        )
        protocol.assert_genuine_encoder_name("openh264")
        _assert_raises(protocol.ProtocolError, lambda: protocol.assert_genuine_encoder_name("mock-encoder"), "mock encoder allowed")

    # ------------------------------------------------------------------
    # ST-16: RFC 6455 WebSocket Client Loopback Verification
    # ------------------------------------------------------------------
    @reg.register(
        "ST-16",
        "RFC 6455 §1.3 accept hash & loopback WebSocket (coalesced post-101, fragments, Ping->Pong)",
        tier=0,
        features=("HOST-01", "HUD-02"),
        mode="SELF_TEST",
    )
    def test_st_16_websocket_loopback(ctx: TestContext) -> None:
        # RFC 6455 §1.3 official vector
        _assert(
            ws_client.compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            "RFC 6455 §1.3 Sec-WebSocket-Accept mismatch",
        )

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        server_saw: dict[str, bytes] = {}
        server_err: list[Exception] = []

        def _ws_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
            b0 = (0x80 if fin else 0x00) | opcode
            plen = len(payload)
            if plen < 126:
                hdr = bytes([b0, plen])
            else:
                hdr = bytes([b0, 126]) + struct.pack("!H", plen)
            return hdr + payload

        def _read_masked(conn: socket.socket) -> tuple[int, bytes]:
            b0, b1 = conn.recv(2)
            assert b1 & 0x80, "Client frame was not masked"
            plen = b1 & 0x7F
            mask = conn.recv(4)
            data = conn.recv(plen)
            unmasked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            return b0 & 0x0F, unmasked

        def _server() -> None:
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(4.0)
                    req = conn.recv(4096).decode("ascii")
                    key = [ln.split(":", 1)[1].strip() for ln in req.split("\r\n") if ln.lower().startswith("sec-websocket-key:")][0]
                    acc = ws_client.compute_ws_accept(key)
                    # Coalesce 101 response + initial JSON text frame in ONE sendall!
                    f1 = _ws_frame(ws_client.OP_TEXT, b'{"fps":60,"rtt_ms":3}')
                    resp = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {acc}\r\n\r\n"
                    ).encode("ascii") + f1
                    conn.sendall(resp)

                    # Send Ping + fragmented JSON message
                    conn.sendall(_ws_frame(ws_client.OP_PING, b"ping42"))
                    conn.sendall(_ws_frame(ws_client.OP_TEXT, b'{"bitrate_', fin=False))
                    conn.sendall(_ws_frame(ws_client.OP_CONT, b'kbps":18000}', fin=True))

                    # Expect Pong echo + client text + Close(1000)
                    op_pong, pong_pl = _read_masked(conn)
                    server_saw["pong"] = bytes([op_pong]) + pong_pl
                    op_txt, txt_pl = _read_masked(conn)
                    server_saw["text"] = bytes([op_txt]) + txt_pl
                    op_cls, cls_pl = _read_masked(conn)
                    server_saw["close"] = bytes([op_cls]) + cls_pl
            except Exception as exc:  # noqa: BLE001
                server_err.append(exc)
            finally:
                srv.close()

        th = threading.Thread(target=_server, daemon=True)
        th.start()
        with ws_client.WebSocketClient(port, timeout=4.0) as ws:
            msgs = ws.collect_json(count=2, timeout=4.0)
            _assert(msgs == [{"fps": 60, "rtt_ms": 3}, {"bitrate_kbps": 18000}], f"Unexpected WS msgs: {msgs}")
            ws.send_text("hello-server")
        th.join(timeout=4.0)
        _assert(not server_err, f"WS loopback server error: {server_err}")
        _assert(server_saw.get("pong") == bytes([ws_client.OP_PONG]) + b"ping42", f"Missing Pong reply: {server_saw}")
        _assert(server_saw.get("text") == bytes([ws_client.OP_TEXT]) + b"hello-server", f"Missing client text: {server_saw}")
        _assert(server_saw.get("close", b"")[:3] == bytes([ws_client.OP_CLOSE]) + struct.pack("!H", 1000), "Missing Close(1000)")

    # ------------------------------------------------------------------
    # ST-17: /proc/<pid>/fd + /proc/net/* Loopback vs 0.0.0.0 Inspector
    # ------------------------------------------------------------------
    @reg.register(
        "ST-17",
        "Linux /proc/net/{tcp,udp} accurately distinguishes 127.0.0.1 vs 0.0.0.0",
        tier=0,
        features=("SEC-01", "HOST-01"),
        mode="SELF_TEST",
    )
    def test_st_17_proc_net_socket_inspector(ctx: TestContext) -> None:
        s_lo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_any = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s_lo.bind(("127.0.0.1", 0))
            s_lo.listen(1)
            p_lo = s_lo.getsockname()[1]

            s_any.bind(("0.0.0.0", 0))
            s_any.listen(1)
            p_any = s_any.getsockname()[1]

            s_udp.bind(("127.0.0.1", 0))
            p_udp = s_udp.getsockname()[1]

            pid = os.getpid()
            matched_lo = harness.assert_port_loopback_only(pid, p_lo, use_single_pid=True)
            _assert(len(matched_lo) >= 1 and matched_lo[0].ip == "127.0.0.1", f"Bad lo match: {matched_lo}")

            _assert_raises(
                harness.SocketBindingError,
                lambda: harness.assert_port_loopback_only(pid, p_any, use_single_pid=True),
                "0.0.0.0 socket must fail loopback-only check",
            )

            matched_udp = harness.assert_port_loopback_only(pid, p_udp, protos=("udp4",), use_single_pid=True)
            _assert(len(matched_udp) == 1 and matched_udp[0].ip == "127.0.0.1", f"Bad udp match: {matched_udp}")
            _assert(harness.is_strict_loopback("127.0.0.1") and harness.is_strict_loopback("::1"), "Loopback classify failed")
            _assert(not harness.is_strict_loopback("0.0.0.0") and not harness.is_strict_loopback("::"), "Wildcard classified as loopback")
        finally:
            s_lo.close()
            s_any.close()
            s_udp.close()

    # ------------------------------------------------------------------
    # ST-18: PortAllocator Dual-TCP+UDP Collision Avoidance
    # ------------------------------------------------------------------
    @reg.register(
        "ST-18",
        "PortAllocator dual TCP+UDP allocation & occupy_tcp_port helper",
        tier=0,
        features=("HOST-01",),
        mode="SELF_TEST",
    )
    def test_st_18_port_allocator(ctx: TestContext) -> None:
        alloc = harness.PortAllocator()
        p1 = alloc.allocate_host_ports(usb_only=True)
        p2 = alloc.allocate_host_ports(usb_only=False)
        all_ports = {p1.control_port, p1.media_port, p1.ui_port, p2.control_port, p2.media_port, p2.ui_port}
        _assert(len(all_ports) == 6, f"PortAllocator returned duplicate ports: {p1}, {p2}")

        with alloc.occupy_tcp_port("127.0.0.1", 0) as busy:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                _assert_raises(OSError, lambda: s.bind(("127.0.0.1", busy)), "occupied port was bindable")
            finally:
                s.close()

    # ------------------------------------------------------------------
    # ST-19: HostProcess Fail-Fast & Process-Group Hygiene on Stubs
    # ------------------------------------------------------------------
    @reg.register(
        "ST-19",
        "HostProcess fail-fast on instant-exit stub & zero-orphan killpg on hanging stub",
        tier=0,
        features=("HOST-01", "HOST-04"),
        mode="SELF_TEST",
    )
    def test_st_19_host_process_stubs(ctx: TestContext) -> None:
        # 1. Instant-exit stub must fail fast (< 1.5s) with HostStartupError
        fast_stub = ctx.tmp_dir / "instant_exit.sh"
        fast_stub.write_text("#!/bin/sh\necho 'boom-stderr' >&2\nexit 0\n", encoding="utf-8")
        fast_stub.chmod(fast_stub.stat().st_mode | stat.S_IXUSR)

        ports1 = ctx.ports.allocate_host_ports(usb_only=True)
        t0 = time.monotonic()
        hp1 = harness.HostProcess(fast_stub, ports1, startup_timeout=10.0)
        _assert_raises(harness.HostStartupError, hp1.start, "Instant-exit stub must raise HostStartupError")
        elapsed = time.monotonic() - t0
        _assert(elapsed < 2.0, f"Instant-exit stub took {elapsed:.2f}s instead of failing fast")

        # 2. Hanging stub spawning grandchild `sleep 60` -> must reap entire process group
        hang_stub = ctx.tmp_dir / "hang_with_child.sh"
        hang_stub.write_text("#!/bin/sh\nsleep 60 &\nwait\n", encoding="utf-8")
        hang_stub.chmod(hang_stub.stat().st_mode | stat.S_IXUSR)

        ports2 = ctx.ports.allocate_host_ports(usb_only=True)
        hp2 = harness.HostProcess(hang_stub, ports2, startup_timeout=0.5)
        _assert_raises(harness.HostStartupError, hp2.start, "Hanging stub must time out startup")
        assert hp2.pgid is not None
        time.sleep(0.15)
        survivors = harness.get_pgid_pids(hp2.pgid)
        _assert(not survivors, f"Grandchild sleep survived HostProcess.stop() in pgid {hp2.pgid}: {survivors}")

        # 3. SIGTERM-ignoring stub spawning grandchild `/bin/sleep 60` interrupted by SIGALRM during stop()
        noterm_stub = ctx.tmp_dir / "noterm_grandchild.sh"
        noterm_stub.write_text(
            "#!/bin/sh\ntrap '' TERM\n/bin/sleep 60 &\nwhile true; do /bin/sleep 1; done\n",
            encoding="utf-8",
        )
        noterm_stub.chmod(noterm_stub.stat().st_mode | stat.S_IXUSR)

        ports3 = ctx.ports.allocate_host_ports(usb_only=True)
        hp3 = harness.HostProcess(noterm_stub, ports3, startup_timeout=0.3)

        old_timer, old_interval = signal.getitimer(signal.ITIMER_REAL)
        old_handler = signal.getsignal(signal.SIGALRM)
        t_sub = time.monotonic()
        try:
            def _sub_alarm(_signum: int, _frame: object) -> None:
                raise harness.TestTimeoutError("ST-19 simulated SIGALRM")

            signal.signal(signal.SIGALRM, _sub_alarm)
            # Startup times out at 0.3s, entering stop(grace_sec=3.0); SIGALRM hits at 0.8s mid-grace-wait!
            signal.setitimer(signal.ITIMER_REAL, 0.8)
            _assert_raises(
                harness.TestTimeoutError,
                hp3.start,
                "SIGTERM-ignoring stub interrupted by SIGALRM during stop() must raise TestTimeoutError",
            )
            signal.setitimer(signal.ITIMER_REAL, 0)
            assert hp3.pgid is not None
            time.sleep(0.15)
            survivors3 = harness.get_pgid_pids(hp3.pgid)
            _assert(
                not survivors3,
                f"SIGTERM-ignoring parent/grandchild survived SIGALRM in pgid {hp3.pgid}: {survivors3}",
            )

            # 4. run_host_oneshot() hanging stub with grandchild `/bin/sleep 60` interrupted by SIGALRM
            marker_file = ctx.tmp_dir / "oneshot_pgid.txt"
            oneshot_stub = ctx.tmp_dir / "oneshot_grandchild.sh"
            oneshot_stub.write_text(
                f"#!/bin/sh\necho $$ > {marker_file}\n/bin/sleep 60 &\nwait\n",
                encoding="utf-8",
            )
            oneshot_stub.chmod(oneshot_stub.stat().st_mode | stat.S_IXUSR)

            signal.setitimer(signal.ITIMER_REAL, 0.4)
            _assert_raises(
                harness.TestTimeoutError,
                lambda: harness.run_host_oneshot(oneshot_stub, ["--version"], timeout=10.0),
                "run_host_oneshot interrupted by SIGALRM must raise TestTimeoutError",
            )
            signal.setitimer(signal.ITIMER_REAL, 0)
            time.sleep(0.15)
            if marker_file.is_file():
                os_pgid = int(marker_file.read_text(encoding="utf-8").strip())
                survivors4 = harness.get_pgid_pids(os_pgid)
                _assert(
                    not survivors4,
                    f"run_host_oneshot parent/grandchild survived SIGALRM in pgid {os_pgid}: {survivors4}",
                )
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
            if old_timer > 0:
                rem_outer = max(1.0, old_timer - (time.monotonic() - t_sub))
                signal.setitimer(signal.ITIMER_REAL, rem_outer, old_interval)

    # ------------------------------------------------------------------
    # ST-20: Fail-Closed Binary Discovery & Static Validators
    # ------------------------------------------------------------------
    @reg.register(
        "ST-20",
        "Fail-closed resolve_host_binary & static shell/PowerShell/YAML/bilingual validators",
        tier=0,
        features=("PKG-01", "I18N-01"),
        mode="SELF_TEST",
    )
    def test_st_20_fail_closed_and_static_validators(ctx: TestContext) -> None:
        # Missing explicit binary MUST raise HostBinaryNotFoundError
        _assert_raises(
            harness.HostBinaryNotFoundError,
            lambda: harness.resolve_host_binary("/nonexistent/screenlink-host"),
            "missing --host-bin",
        )

        # Shell validator positive & negative
        good_sh = ctx.tmp_dir / "good.sh"
        good_sh.write_text("#!/usr/bin/env bash\nset -euo pipefail\necho 'screenlink udev'\n", encoding="utf-8")
        harness.check_shell_script(good_sh, required_patterns=[r"screenlink"])

        bad_sh = ctx.tmp_dir / "bad.sh"
        bad_sh.write_text("#!/usr/bin/env bash\nif true; then\n  echo 'missing fi'\n", encoding="utf-8")
        _assert_raises(harness.DeliverableContractError, lambda: harness.check_shell_script(bad_sh), "broken bash syntax")

        # PowerShell validator positive & negative
        good_ps1 = ctx.tmp_dir / "good.ps1"
        good_ps1.write_text("# Firewall setup\n$ports = @(19800, 19801, 5353)\nforeach ($p in $ports) { Write-Host $p }\n", encoding="utf-8")
        harness.check_powershell_script(good_ps1, required_patterns=[r"19800", r"5353"])

        bad_ps1 = ctx.tmp_dir / "bad.ps1"
        bad_ps1.write_text("function Broken { Write-Host 'unclosed brace'\n", encoding="utf-8")
        _assert_raises(harness.DeliverableContractError, lambda: harness.check_powershell_script(bad_ps1), "unclosed PS1 brace")

        # Workflow YAML validator positive & negative
        good_yml = ctx.tmp_dir / "ci.yml"
        good_yml.write_text(
            "name: ScreenLink CI\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "  pull_request:\n"
            "jobs:\n"
            "  linux:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: cargo test --workspace\n",
            encoding="utf-8",
        )
        _, jobs = harness.check_workflow_yaml(good_yml, required_patterns=[r"ubuntu-latest"])
        _assert(jobs == ["linux"], f"Expected ['linux'] jobs, got {jobs}")

        bad_yml = ctx.tmp_dir / "bad.yml"
        bad_yml.write_text(
            "name: Bad\n"
            "on:\n"
            "\tpush:\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo hi\n"
            "      - run: echo bye\n"
            "      - run: echo end\n",
            encoding="utf-8",
        )
        _assert_raises(harness.DeliverableContractError, lambda: harness.check_workflow_yaml(bad_yml), "tabbed YAML")

        # Bilingual doc validator positive & negative
        good_doc = ctx.tmp_dir / "GUIDE.md"
        good_doc.write_text(
            "# Guía de Instalación y Configuración / Installation & Setup Guide\n\n"
            "## Español\n"
            "Requisitos para conectar tu tableta como pantalla extendida de escritorio con baja latencia.\n"
            "Abre el puerto y concede permisos de grabación.\n\n"
            "## English\n"
            "Requirements to connect your tablet as a low-latency extended desktop display.\n"
            "Configure the port and permissions following this quick start guide.\n",
            encoding="utf-8",
        )
        harness.check_bilingual_doc(good_doc, min_bytes=200)

        mono_doc = ctx.tmp_dir / "EN_ONLY.md"
        mono_doc.write_text(
            "# Setup Guide\n\nThis document only contains English installation and setup instructions "
            "for desktop display connection, port configuration, permissions, and troubleshooting.\n" * 4,
            encoding="utf-8",
        )
        _assert_raises(
            harness.DeliverableContractError,
            lambda: harness.check_bilingual_doc(mono_doc, min_bytes=100),
            "English-only doc must fail bilingual check",
        )
