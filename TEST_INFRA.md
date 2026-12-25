# ScreenLink — Independent E2E Testing Infrastructure (`TEST_INFRA.md`)

## 1. Purpose & Opaque-Box Design Principles

This document specifies the independent, requirement-driven, opaque-box End-to-End (E2E) testing infrastructure for **ScreenLink** (`/home/antigravity/Fabipers/Drupal/tests/e2e/`).

### Core Invariants
1. **Requirement-Driven & Opaque-Box**: Every assertion is derived strictly from `/home/antigravity/Fabipers/Drupal/.agents/teamwork/ORIGINAL_REQUEST.md` and the public interface contracts in `/home/antigravity/Fabipers/Drupal/PROJECT.md` (CLI flags of `screenlink-host`, `ScreenLink v1` 24-byte big-endian wire protocol on TCP `19800` & UDP/TCP `19801`, local HTTP/WebSocket Dashboard on `127.0.0.1:19880`, Android Gradle unit tests & `aapt2 dump badging`, cross-platform setup scripts, GitHub Actions CI/release workflows, and bilingual `ES`/`EN` documentation). The suite **NEVER** imports or copies Rust or Kotlin implementation code.
2. **100% Pure Python 3 Stdlib**: Runs hermetically on this Linux VM (Python `3.12+`) and GitHub Actions `ubuntu-latest` with **zero** third-party `pip` packages (`socket`, `struct`, `hashlib`, `hmac`, `http.client`, `urllib.parse`, `subprocess`, `json`, `zipfile`, `xml.etree.ElementTree`, `threading`, `signal`, `ipaddress`, etc.), including independent pure-Python **RFC 8439 ChaCha20-Poly1305 AEAD**, **RFC 5869 HKDF-SHA256**, **RFC 6455 WebSocket**, **ITU-T Annex-B H.264/HEVC NALU parser**, **UDP fragmenter/reassembler**, and Linux `/proc/net/*` loopback-binding verification.
3. **Strict Fail-Closed & Zero Silent Skips**:
   - Missing `screenlink-host`, missing `android/gradlew` or `app-debug.apk`, missing `protocol/vectors/`, missing scripts, missing workflows, or unimplemented behaviors **MUST FAIL** (`status="FAIL"`, non-zero exit code).
   - `unittest.SkipTest` or conditional early-return skips are **strictly forbidden** — any skip attempt is intercepted by `run_e2e.py`, counted as `FAIL` (`ForbiddenSkipError`), and fails the run.
   - Exit code `0` is emitted **ONLY IF** `total > 0 and passed == total and failed == 0 and errors == 0 and skipped == 0` AND (when unfiltered) tier minimum test count thresholds and 36/36 feature coverage (Tier 1 / `all`) are satisfied.
4. **Genuine Signal Verification (Anti-Mock)**:
   - Live video streaming tests assert real ITU-T Annex-B start codes (`00 00 00 01` / `00 00 01`), H.264 NAL unit types (`SPS=7`, `PPS=8`, `IDR=5`, `non-IDR=1`), `forbidden_zero_bit == 0`, and non-trivial IDR byte length.
   - `DISPLAY_CONFIG_ACK.encoder_name` must be non-empty and never a placeholder (`mock`, `dummy`, `fake`, `stub`).
   - Android tests execute real `./gradlew :app:testDebugUnitTest :app:assembleDebug --no-daemon` (cached at most once per `run_e2e.py` process invocation, never persisted across runs), parse real JUnit XML reports (rejecting 0-test suites), and verify `app-debug.apk` with `/opt/android-sdk/build-tools/35.0.0/aapt2 dump badging`.
5. **Zero-Flake Process & Port Hygiene**:
   - Every `screenlink-host` instance uses dynamically allocated collision-free ephemeral ports (`PortAllocator`, checking dual TCP+UDP availability for `--media-port`) and runs in a dedicated process group (`start_new_session=True`) with bounded 2000-line stdout/stderr reader threads, passive `/proc/net/tcp` readiness verification, deterministic `SIGTERM → 3s → SIGKILL` teardown, `atexit` safety net, and post-test orphan enforcement.

---

## 2. Directory Layout (`tests/e2e/`)

```text
tests/e2e/
├── __init__.py             # Package marker for tests.e2e
├── run_e2e.py              # Executable CLI runner (--tier, --self-test, --list, --host-bin, --timeout, --json-out, --filter, --verbose, --fail-fast)
├── self_test.py            # Independent harness, RFC 8439/5869 crypto, framing, Annex-B, UDP, WebSocket & fail-closed self-tests (≥18 tests)
├── tier1_features.py       # Tier 1: Isolated happy-path feature coverage across all 36 features (40 tests: T1-01..T1-40)
├── tier2_boundaries.py     # Tier 2: Boundary Value Analysis & corner cases (24 tests: T2-01..T2-24)
├── tier3_combinations.py   # Tier 3: Pairwise cross-feature integration combinations (10 tests: T3-01..T3-10)
├── tier4_scenarios.py      # Tier 4: Real-world end-user application workloads (10 scenarios: T4-01..T4-10)
└── lib/
    ├── __init__.py
    ├── crypto.py           # Pure-Python RFC 8439 ChaCha20-Poly1305, RFC 5869 HKDF-SHA256, PIN HMAC, CryptoProfile public-spec loader
    ├── protocol.py         # Independent ScreenLink v1 24B framing, all 24 msg codecs, Annex-B/AVCC parser, UDP fragmenter/reassembler, NTP RTT, AIMD ABR, ScreenLinkClient
    ├── ws_client.py        # Stdlib HostApiClient (/api/*) & pure-Python RFC 6455 WebSocketClient (/ws)
    └── harness.py          # Binary discovery, PortAllocator, HostProcess, /proc/net/* socket checker, XvfbHelper, AndroidHelper, static deliverable validators, TestRegistry/TestContext
```

---

## 3. Canonical Contract Reconciliation

Where earlier surveys differ, `PROJECT.md` is authoritative:

| Contract Parameter | Authoritative Value (`PROJECT.md`) |
|---|---|
| Wire Header Size & Format | **24 bytes**, big-endian (`!HBBBBHIQI`), `magic=0x534C ("SL")`, `version=0x01` |
| Payload Safety Caps | Control `≤ 1 MiB` (`1_048_576 B`), Clipboard text `≤ 1 MiB` (wire payload `≤ 1_048_585 B` incl. 9 B sub-header), Video `≤ 8 MiB` (`8_388_608 B`), UDP total datagram `≤ 1360 B` (`24 B` header + `≤ 1336 B` payload) |
| Message Type Count | **24 canonical types**: Control (`0x01..0x0A, 0x0F, 0x20..0x21`), Video (`0x10..0x11`), Audio (`0x30..0x31`), Input (`0x40..0x45`, USB HID modifiers `0x01=LCtrl, 0x02=LShift, 0x04=LAlt, 0x08=LMeta`), Clipboard (`0x50`) |
| Default Network Ports | Control TCP `19800`, Media UDP/TCP `19801`, Web Dashboard HTTP/WS `127.0.0.1:19880` (auto-fallback on conflict, NEVER `0.0.0.0`) |
| mDNS Service Type | `_screenlink._tcp.local.` (TXT keys: `v, host, os, id, port, udp, codecs, pin`) |
| QR Pairing URI | `screenlink://pair?host=<ip>&port=<ctrl>&pin=<6digit>&fp=<sha256>&name=<enc>&os=<os>` |
| PIN Auth & Rate-Limit | `AUTH_REQUEST (0x03)` is 65 B (`auth_method:u8 [0=PinHmac, 1=TokenHmac] \|\| client_nonce[32] \|\| HMAC-SHA256[32]`); 5 failed attempts → `60s` lockout (`status=2` / HTTP `429`), doubling up to `900s` |
| AEAD Encryption | `FLAG_ENCRYPTED (0x04)`: RFC 8439 ChaCha20-Poly1305 keyed via HKDF-SHA256 (`info=b"screenlink-v1-aead-key"`, AAD = full 24 B header), 12-byte nonce `[channel, 0, 0, 0, seq_be_4, direction_4]` (`direction: 0=HostToClient, 1=ClientToHost`) |
| Android Package & SDK | `com.screenlink.tablet`, `minSdk=26`, `targetSdk=35`, `compileSdk=35`, pure Kotlin (no NDK) |

> **Opaque-Box Crypto Profile Discovery**: `lib/crypto.py` provides canonical `PROJECT.md` defaults AND `CryptoProfile.load_from_public_spec(repo_root)` which reads **only** public contract files (`protocol/vectors/manifest.json` + `.bin` vectors and `protocol/SPEC.md`, never Rust/Kotlin source code) to align exact HKDF `info`, AAD mode, direction integers, and token reconnect encoding, failing closed if an encrypted golden vector cannot be decrypted cleanly.

---

## 4. Minimum Test Count Thresholds & Tier Architecture

| Tier | Methodology | Min Threshold | Planned Tests | Scope & Coverage Requirement |
|---|---|---:|---:|---|
| **Self-Test (`--self-test`)** | Independent library & harness verification | **≥ 15** | **20** | Official RFC 8439 (§§2.3.2, 2.4.2, 2.5.2, 2.8.2 + tamper) & RFC 5869 (App A.1–A.3) vectors, all 24 msg codecs, Annex-B/AVCC, UDP loss/reassembly, NTP RTT, AIMD ABR, RFC 6455 WS loopback, `/proc/net` loopback check, negative fail-closed & process-group cleanup checks |
| **Tier 1 (`--tier 1`)** | Category-Partition Happy Path | **≥ 36** | **40** (`T1-01`..`T1-40`) | **100% (36 / 36)** of Feature IDs in `PROJECT.md` directly covered |
| **Tier 2 (`--tier 2`)** | Boundary Value Analysis & Corner Cases | **≥ 20** | **24** (`T2-01`..`T2-24`) | Framing/magic/version/caps, 401/429 PIN lockout, unauth rejection, token revoke, odd/OOB res & FPS, UDP drop→IDR & IDR rate-limit, static heartbeat, held-key release, clipboard dedup & cap, extreme/negative coords & viewport/cutout clamping, `--usb-only` & UI loopback binding, UI port auto-fallback, Spanish UTF-8, AEAD tamper, thermal/lock hygiene, `SIGTERM` teardown |
| **Tier 3 (`--tier 3`)** | Pairwise Cross-Feature Combinations | **≥ 8** | **10** (`T3-01`..`T3-10`) | AEAD+UDP+ABR; USB-only+PIN rotate+revoke; Dashboard `/api/config`↔stream↔`/ws`; simultaneous A/V+touch/stylus/mouse/keyboard+clipboard; grace timer+token reconnect+IDR; 3-way golden vector parity (Rust↔Kotlin↔Python); Extend↔Mirror+res/FPS+orientation; bilingual ES/EN parity; split-channel TCP HoL isolation; cross-platform scripts/CI coherence |
| **Tier 4 (`--tier 4`)** | Real-World End-User Workloads | **≥ 10** | **10** (`T4-01`..`T4-10`) | Dual-Host MacBook+PC switch, Zero-Lag USB Wired Xvfb→H.264, 5GHz Wi-Fi UDP loss+ABR, Interactive Multimedia & Drawing, Security & Rogue Client Attack, Live Dashboard Operator Control, Full Android APK & Unit Deliverable, Cross-Platform Onboarding/CI/Bilingual Audit, Sustained 12s Multimedia+Freeze+Orientation, Multi-Monitor Negative-Space+Abrupt Disconnect+Teardown |
| **Total (`--tier all`)** | Complete E2E Suite | **≥ 74** | **84** | 100% of all 36 features across Tiers 1–4 |

---

## 5. Complete 36-Feature Traceability Matrix

| # | Feature ID | Tier 1 | Tier 2 | Tier 3 | Tier 4 |
|---:|---|---|---|---|---|
| 1 | `REPO-01` | `T1-01` | — | — | `T4-08` |
| 2 | `PROTO-01` | `T1-02`, `T1-03` | `T2-01..04`, `T2-16` | `T3-06`, `T3-09` | `T4-01`, `T4-06` |
| 3 | `PROTO-02` | `T1-04` | `T2-11`, `T2-12` | `T3-01`, `T3-06`, `T3-09` | `T4-02` |
| 4 | `PROTO-03` | `T1-05` | — | `T3-06`, `T3-07` | `T4-01`, `T4-09` |
| 5 | `PROTO-04` | `T1-06`, `T1-07` | `T2-05`, `T2-06`, `T2-22` | `T3-01`, `T3-05`, `T3-06` | `T4-02`, `T4-06` |
| 6 | `PROTO-05` | `T1-08` | — | `T3-01` | `T4-01`, `T4-02`, `T4-09` |
| 7 | `CONN-01` | `T1-09` | `T2-19` | `T3-02`, `T3-09` | `T4-01`, `T4-04` |
| 8 | `CONN-02` | `T1-10` | — | — | `T4-07`, `T4-08` |
| 9 | `CONN-03` | `T1-11` | — | `T3-09`, `T3-10` | `T4-02`, `T4-07` |
| 10 | `CONN-04` | `T1-12` | `T2-05`, `T2-06` | `T3-02` | `T4-02`, `T4-04`, `T4-06` |
| 11 | `CONN-05` | `T1-13` | — | `T3-05` | `T4-05`, `T4-07` |
| 12 | `CONN-06` | `T1-14` | `T2-13` | `T3-05` | `T4-05`, `T4-10` |
| 13 | `DISP-01` | `T1-15`, `T1-16` | `T2-24` | `T3-04`, `T3-05`, `T3-07` | `T4-01`, `T4-04`, `T4-10` |
| 14 | `DISP-02` | `T1-17` | `T2-09`, `T2-10` | `T3-03`, `T3-07` | `T4-04`, `T4-09` |
| 15 | `DISP-03` | `T1-18` | `T2-12` | `T3-01`, `T3-03` | `T4-01`, `T4-02`, `T4-04` |
| 16 | `DISP-04` | `T1-19` | — | `T3-07` | `T4-09` |
| 17 | `DISP-05` | `T1-20` | `T2-18` | — | `T4-07` |
| 18 | `DISP-06` | `T1-21` | `T2-23` | — | `T4-07` |
| 19 | `MEDIA-01` | `T1-22` | — | `T3-06` | `T4-07` |
| 20 | `AUDIO-01` | `T1-23` | — | `T3-03`, `T3-04` | `T4-02`, `T4-04`, `T4-07` |
| 21 | `INPUT-01` | `T1-24` | `T2-17`, `T2-18` | `T3-04` | `T4-03`, `T4-10` |
| 22 | `INPUT-02` | `T1-25` | `T2-17` | `T3-04` | `T4-03` |
| 23 | `INPUT-03` | `T1-26` | `T2-17` | `T3-04` | `T4-03`, `T4-07` |
| 24 | `INPUT-04` | `T1-27` | `T2-14`, `T2-21` | `T3-04` | `T4-03`, `T4-10` |
| 25 | `INPUT-05` | `T1-28` | `T2-15`, `T2-16`, `T2-21` | `T3-04` | `T4-03` |
| 26 | `HUD-01` | `T1-29` | — | — | `T4-07` |
| 27 | `HUD-02` | `T1-30` | — | `T3-03` | `T4-04`, `T4-07`, `T4-09` |
| 28 | `HUD-03` | `T1-31` | — | — | `T4-07`, `T4-09` |
| 29 | `HOST-01` | `T1-32`, `T1-33` | `T2-08`, `T2-19`, `T2-20`, `T2-24` | `T3-02`, `T3-03`, `T3-08` | `T4-04`, `T4-08` |
| 30 | `HOST-02` | `T1-34` | — | `T3-10` | `T4-08` |
| 31 | `HOST-03` | `T1-35` | — | `T3-10` | `T4-08` |
| 32 | `HOST-04` | `T1-36` | `T2-24` | `T3-07`, `T3-08`, `T3-10` | `T4-01`, `T4-08` |
| 33 | `SEC-01` | `T1-37` | `T2-05..08`, `T2-19`, `T2-22` | `T3-02` | `T4-06` |
| 34 | `PERF-01` | `T1-38` | `T2-23` | — | `T4-07` |
| 35 | `I18N-01` | `T1-39` | `T2-21` | `T3-08` | `T4-04`, `T4-08` |
| 36 | `PKG-01` | `T1-40` | — | `T3-08`, `T3-10` | `T4-08` |

---

## 6. CLI Execution Contract (`tests/e2e/run_e2e.py`)

```bash
# 1. Independent harness & pure-Python RFC 8439/5869/protocol self-tests (no host binary required)
python3 tests/e2e/run_e2e.py --self-test

# 2. List tests (all tiers or single tier)
python3 tests/e2e/run_e2e.py --list --tier all
python3 tests/e2e/run_e2e.py --list --tier 1

# 3. Progressive tier execution against compiled deliverables
python3 tests/e2e/run_e2e.py --tier 1
python3 tests/e2e/run_e2e.py --tier 2
python3 tests/e2e/run_e2e.py --tier 3
python3 tests/e2e/run_e2e.py --tier 4
python3 tests/e2e/run_e2e.py --tier all --json-out /tmp/screenlink-e2e.json

# 4. Explicit host binary & filtering (also used for negative fail-closed checks)
python3 tests/e2e/run_e2e.py --tier 1 --host-bin /path/to/screenlink-host --filter HOST-01 --timeout 30 --verbose
```

### Exit Codes
- `0`: All selected tests passed (`total > 0`, `passed == total`, `failed == 0`, `errors == 0`, `skipped == 0`) AND minimum threshold / 36-feature invariants met (when unfiltered).
- `1`: One or more tests failed, errored, attempted a forbidden skip, or threshold invariants were unmet.
- `2`: Invalid CLI arguments or zero matching tests for `--list` / `--filter`.
