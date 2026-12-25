"""Pure-Python stdlib cryptography for ScreenLink v1 E2E testing.

Implements independently from RFC specifications (zero third-party deps):
- RFC 8439: ChaCha20, Poly1305, AEAD_CHACHA20_POLY1305 (verify-before-decrypt)
- RFC 5869: HKDF-SHA256 (Extract & Expand)
- ScreenLink v1 PIN HMAC-SHA256, AEAD key/nonce derivation, and opaque-box
  CryptoProfile discovery from public contract artifacts only
  (`protocol/vectors/manifest.json` + `.bin` vectors and `protocol/SPEC.md`).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import re
import struct
from pathlib import Path
from typing import Any, Iterable, Optional

CHACHA20_CONSTANTS: tuple[int, int, int, int] = (
    0x61707865,  # "expa"
    0x3320646E,  # "nd 3"
    0x79622D32,  # "2-by"
    0x6B206574,  # "te k"
)

_POLY1305_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
_POLY1305_PRIME = (1 << 130) - 5
_MASK128 = (1 << 128) - 1
_MASK32 = 0xFFFFFFFF

AEAD_TAG_LEN = 16


class AeadAuthError(Exception):
    """Raised when ChaCha20-Poly1305 tag verification fails or ciphertext is invalid."""


class CryptoSpecError(Exception):
    """Raised when public protocol crypto vectors/spec fail closed verification."""


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & _MASK32) | (v >> (32 - c))


def _quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 16)

    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 12)

    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 8)

    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """RFC 8439 §2.3 ChaCha20 64-byte keystream block function."""
    if len(key) != 32:
        raise ValueError(f"ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 12:
        raise ValueError(f"ChaCha20 nonce must be 12 bytes, got {len(nonce)}")
    if not (0 <= counter <= _MASK32):
        raise ValueError(f"ChaCha20 counter out of uint32 range: {counter}")

    state = list(
        CHACHA20_CONSTANTS
        + struct.unpack("<8I", key)
        + (counter,)
        + struct.unpack("<3I", nonce)
    )
    w = state[:]

    for _ in range(10):
        # Column rounds
        _quarter_round(w, 0, 4, 8, 12)
        _quarter_round(w, 1, 5, 9, 13)
        _quarter_round(w, 2, 6, 10, 14)
        _quarter_round(w, 3, 7, 11, 15)
        # Diagonal rounds
        _quarter_round(w, 0, 5, 10, 15)
        _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7, 8, 13)
        _quarter_round(w, 3, 4, 9, 14)

    out = [(w[i] + state[i]) & _MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, initial_counter: int, nonce: bytes, data: bytes) -> bytes:
    """RFC 8439 §2.4 ChaCha20 encryption/decryption XOR stream."""
    if len(key) != 32:
        raise ValueError(f"ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 12:
        raise ValueError(f"ChaCha20 nonce must be 12 bytes, got {len(nonce)}")
    num_blocks = (len(data) + 63) // 64
    if initial_counter < 0 or initial_counter > _MASK32 or initial_counter + num_blocks > 0x1_0000_0000:
        raise ValueError(
            f"ChaCha20 block counter overflow: initial={initial_counter}, blocks={num_blocks}"
        )

    out = bytearray(len(data))
    for blk_idx, off in enumerate(range(0, len(data), 64)):
        ks = chacha20_block(key, initial_counter + blk_idx, nonce)
        chunk = data[off : off + 64]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
    return bytes(out)


def poly1305_mac(msg: bytes, one_time_key: bytes) -> bytes:
    """RFC 8439 §2.5 Poly1305 one-time 16-byte authenticator."""
    if len(one_time_key) != 32:
        raise ValueError(f"Poly1305 one-time key must be 32 bytes, got {len(one_time_key)}")

    r = int.from_bytes(one_time_key[:16], "little") & _POLY1305_CLAMP
    s = int.from_bytes(one_time_key[16:32], "little")
    acc = 0

    for off in range(0, len(msg), 16):
        block = msg[off : off + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % _POLY1305_PRIME

    tag_int = (acc + s) & _MASK128
    return tag_int.to_bytes(16, "little")


def poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    """RFC 8439 §2.6 Poly1305 one-time key generation (counter=0, first 32 bytes)."""
    return chacha20_block(key, 0, nonce)[:32]


def _pad16(data: bytes) -> bytes:
    rem = len(data) & 15
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def _aead_mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    return (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )


def chacha20_poly1305_encrypt_detached(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> tuple[bytes, bytes]:
    """RFC 8439 §2.8 AEAD_CHACHA20_POLY1305 returning (ciphertext, tag)."""
    otk = poly1305_key_gen(key, nonce)
    ciphertext = chacha20_xor(key, 1, nonce, plaintext)
    tag = poly1305_mac(_aead_mac_data(aad, ciphertext), otk)
    return ciphertext, tag


def chacha20_poly1305_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """RFC 8439 §2.8 AEAD_CHACHA20_POLY1305 returning ciphertext || 16-byte tag."""
    ciphertext, tag = chacha20_poly1305_encrypt_detached(key, nonce, plaintext, aad)
    return ciphertext + tag


def chacha20_poly1305_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """RFC 8439 §2.8 AEAD_CHACHA20_POLY1305 with constant-time verify-before-decrypt."""
    if len(ciphertext_and_tag) < AEAD_TAG_LEN:
        raise AeadAuthError(
            f"Ciphertext shorter than {AEAD_TAG_LEN}-byte Poly1305 tag: {len(ciphertext_and_tag)}"
        )
    ct = ciphertext_and_tag[:-AEAD_TAG_LEN]
    tag = ciphertext_and_tag[-AEAD_TAG_LEN:]
    otk = poly1305_key_gen(key, nonce)
    expected_tag = poly1305_mac(_aead_mac_data(aad, ct), otk)
    if not hmac.compare_digest(expected_tag, tag):
        raise AeadAuthError("Poly1305 authentication tag verification failed")
    return chacha20_xor(key, 1, nonce, ct)


# ---------------------------------------------------------------------------
# RFC 5869 HKDF-SHA256
# ---------------------------------------------------------------------------


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 §2.2 HKDF-Extract using HMAC-SHA256."""
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 §2.3 HKDF-Expand using HMAC-SHA256."""
    if len(prk) < 32:
        raise ValueError(f"HKDF PRK must be at least 32 bytes, got {len(prk)}")
    if not (0 <= length <= 255 * 32):
        raise ValueError(f"HKDF output length must be 0..{255 * 32}, got {length}")

    t = b""
    okm = bytearray()
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes = b"", length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 (Extract + Expand)."""
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)


# ---------------------------------------------------------------------------
# ScreenLink v1 Auth & AEAD Profile
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CryptoProfile:
    """Opaque-box ScreenLink v1 crypto parameters."""

    hkdf_info: bytes = b"screenlink-v1-aead-key"
    hkdf_ikm_is_pin_hash: bool = True
    dir_client_to_host: int = 1
    dir_host_to_client: int = 0
    aad_mode: str = "header_24"  # "header_24" | "header_20" | "empty"
    token_auth_mode: str = "hmac_token"  # "hmac_token" | "zero_nonce_raw" | "prefixed"
    source: str = "canonical-default"

    def compute_aad(self, header_24: bytes) -> bytes:
        if len(header_24) != 24:
            raise ValueError(f"Expected 24-byte header, got {len(header_24)}")
        if self.aad_mode == "header_24":
            return header_24
        if self.aad_mode == "header_20":
            return header_24[:20]
        if self.aad_mode == "empty":
            return b""
        raise ValueError(f"Unknown aad_mode: {self.aad_mode!r}")

    @classmethod
    def load_from_public_spec(cls, repo_root: Path) -> "CryptoProfile":
        """Discover ScreenLink v1 crypto parameters strictly from public contract files.

        Reads ONLY `protocol/vectors/manifest.json` (+ referenced `.bin` files) and
        `protocol/SPEC.md`. NEVER inspects Rust or Kotlin implementation code.
        Fails closed if an encrypted golden vector exists in `manifest.json` and
        cannot be decrypted by any documented profile.
        """
        repo_root = Path(repo_root)
        manifest_path = repo_root / "protocol" / "vectors" / "manifest.json"
        spec_path = repo_root / "protocol" / "SPEC.md"

        hkdf_info = b"screenlink-v1-aead-key"
        hkdf_ikm_is_pin_hash = True
        dir_c2h = 1
        dir_h2c = 0
        aad_mode = "header_24"
        token_auth_mode = "hmac_token"
        source_parts: list[str] = []

        # 1. Inspect protocol/SPEC.md for documented labels/parameters
        spec_info_candidates: list[bytes] = []
        if spec_path.is_file():
            spec_text = spec_path.read_text(encoding="utf-8", errors="replace")
            source_parts.append("SPEC.md")
            for m in re.finditer(r'info\s*=\s*b?["\']([^"\']{0,64})["\']', spec_text):
                cand = m.group(1).encode("utf-8")
                if cand not in spec_info_candidates:
                    spec_info_candidates.append(cand)
            if spec_info_candidates:
                hkdf_info = spec_info_candidates[0]
            lower_spec = spec_text.lower()
            if "aad" in lower_spec:
                if (
                    "24-byte" in lower_spec
                    or "header[0..24]" in lower_spec
                    or "full header" in lower_spec
                    or "header24" in lower_spec
                ):
                    aad_mode = "header_24"
                elif "header[0..20]" in lower_spec or "first 20" in lower_spec:
                    aad_mode = "header_20"
                elif (
                    "empty aad" in lower_spec
                    or 'aad = ""' in lower_spec
                    or 'aad = b""' in lower_spec
                ):
                    aad_mode = "empty"

            # Parse documented HostToClient / ClientToHost direction integers
            parsed_h2c = _parse_spec_direction(spec_text, "HostToClient")
            parsed_c2h = _parse_spec_direction(spec_text, "ClientToHost")
            if parsed_h2c is not None:
                dir_h2c = parsed_h2c
            if parsed_c2h is not None:
                dir_c2h = parsed_c2h

        # 2. Inspect protocol/vectors/manifest.json (strictly public contract artifact)
        manifest: Optional[dict[str, Any]] = None
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise CryptoSpecError(f"Invalid JSON in {manifest_path}: {exc}") from exc
            source_parts.append("manifest.json")

            if isinstance(manifest, dict):
                meta = manifest.get("crypto") or manifest.get("aead") or manifest
                if isinstance(meta, dict):
                    if isinstance(meta.get("hkdf_info"), str):
                        hkdf_info = meta["hkdf_info"].encode("utf-8")
                    if isinstance(meta.get("aad_mode"), str) and meta["aad_mode"] in {
                        "header_24",
                        "header_20",
                        "empty",
                    }:
                        aad_mode = meta["aad_mode"]
                    if isinstance(meta.get("direction_client_to_host"), int):
                        dir_c2h = meta["direction_client_to_host"]
                    if isinstance(meta.get("direction_host_to_client"), int):
                        dir_h2c = meta["direction_host_to_client"]
                    if isinstance(meta.get("token_auth_mode"), str):
                        token_auth_mode = meta["token_auth_mode"]

                # Verify against any encrypted golden vector if present in manifest
                verified = _verify_encrypted_vectors(
                    manifest_path.parent,
                    manifest,
                    cls(
                        hkdf_info=hkdf_info,
                        hkdf_ikm_is_pin_hash=hkdf_ikm_is_pin_hash,
                        dir_client_to_host=dir_c2h,
                        dir_host_to_client=dir_h2c,
                        aad_mode=aad_mode,
                        token_auth_mode=token_auth_mode,
                        source="+".join(source_parts) or "canonical-default",
                    ),
                    spec_info_candidates,
                )
                if verified is not None:
                    return verified

        return cls(
            hkdf_info=hkdf_info,
            hkdf_ikm_is_pin_hash=hkdf_ikm_is_pin_hash,
            dir_client_to_host=dir_c2h,
            dir_host_to_client=dir_h2c,
            aad_mode=aad_mode,
            token_auth_mode=token_auth_mode,
            source="+".join(source_parts) if source_parts else "canonical-default",
        )


def _parse_spec_direction(spec_text: str, label: str) -> Optional[int]:
    """Extract direction u32 integer associated with HostToClient / ClientToHost in SPEC.md."""
    patterns = (
        rf"`?(?:direction\s*=\s*)?(\d+)(?:u32)?`?\s*(?:\(\s*`?{label}`?\s*\)|=\s*`?{label}`?)",
        rf"`?{label}`?\s*(?:=|:|\()\s*`?(\d+)(?:u32)?`?",
    )
    for pat in patterns:
        m = re.search(pat, spec_text, re.IGNORECASE)
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                continue
    return None


def _decode_hex_field(obj: dict[str, Any], *names: str) -> Optional[bytes]:
    for name in names:
        val = obj.get(name)
        if isinstance(val, str) and val:
            try:
                return bytes.fromhex(val)
            except ValueError:
                return None
    return None


def _iter_manifest_vectors(manifest: dict[str, Any]) -> Iterable[dict[str, Any]]:
    # Canonical protocol/vectors/manifest.json sections
    aead_pkts = manifest.get("aead_packets")
    if isinstance(aead_pkts, list):
        for item in aead_pkts:
            if isinstance(item, dict):
                merged = dict(item)
                merged.setdefault("encrypted", True)
                if "name" not in merged and "id" in merged:
                    merged["name"] = merged["id"]
                yield merged

    wire_msgs = manifest.get("wire_messages")
    if isinstance(wire_msgs, list):
        for item in wire_msgs:
            if isinstance(item, dict):
                merged = dict(item)
                if "name" not in merged and "id" in merged:
                    merged["name"] = merged["id"]
                yield merged

    # Legacy manifest "vectors" list or object (used by self-test fixtures)
    vecs = manifest.get("vectors")
    if isinstance(vecs, list):
        for item in vecs:
            if isinstance(item, dict):
                merged = dict(item)
                if "name" not in merged and "id" in merged:
                    merged["name"] = merged["id"]
                yield merged
    elif isinstance(vecs, dict):
        for name, item in vecs.items():
            if isinstance(item, dict):
                merged = dict(item)
                merged.setdefault("name", name)
                yield merged


def _infer_logical_direction(entry: dict[str, Any]) -> Optional[str]:
    """Infer logical direction ('h2c' or 'c2h') from entry direction label or name/id/file."""
    direction_hint = entry.get("direction")
    if isinstance(direction_hint, str):
        low = direction_hint.strip().lower()
        if low in ("h2c", "host_to_client", "hosttoclient", "server_to_client"):
            return "h2c"
        if low in ("c2h", "client_to_host", "clienttohost", "client_to_server"):
            return "c2h"
    name_tokens = " ".join(
        str(entry.get(k, "")) for k in ("id", "name", "file", "path")
    ).lower()
    if re.search(r"(?:^|[_/-])h2c(?:$|[_/.-])|host_to_client|hosttoclient", name_tokens):
        return "h2c"
    if re.search(r"(?:^|[_/-])c2h(?:$|[_/.-])|client_to_host|clienttohost", name_tokens):
        return "c2h"
    return None


def _verify_encrypted_vectors(
    vectors_dir: Path,
    manifest: dict[str, Any],
    base_profile: CryptoProfile,
    extra_infos: list[bytes],
) -> Optional[CryptoProfile]:
    """If manifest contains encrypted wire vectors, verify decryption strictly (fail-closed)."""
    encrypted_entries: list[dict[str, Any]] = []
    for entry in _iter_manifest_vectors(manifest):
        flags = entry.get("flags", 0)
        is_enc = bool(entry.get("encrypted")) or (isinstance(flags, int) and bool(flags & 0x04))
        name = str(entry.get("name", "")).lower()
        if is_enc or "aead" in name or "encrypted" in name:
            if any(k in entry for k in ("file", "path", "hex", "raw_hex")):
                encrypted_entries.append(entry)

    if not encrypted_entries:
        return None

    # Build ordered candidate profiles
    infos: list[bytes] = []
    entry_infos = [
        entry["hkdf_info"].encode("utf-8")
        for entry in encrypted_entries
        if isinstance(entry.get("hkdf_info"), str)
    ]
    for cand in [
        base_profile.hkdf_info,
        *extra_infos,
        *entry_infos,
        b"screenlink-v1-aead-key",
        b"screenlink-v1-aead",
        b"screenlink-aead",
        b"ScreenLink-v1-AEAD",
        b"",
    ]:
        if cand not in infos:
            infos.append(cand)

    aad_modes = [base_profile.aad_mode] + [
        m for m in ("header_24", "header_20", "empty") if m != base_profile.aad_mode
    ]
    dir_pairs = [
        (base_profile.dir_client_to_host, base_profile.dir_host_to_client),
        (1, 0),
        (0, 1),
        (1, 2),
        (0x43324800, 0x48324300),
    ]
    unique_dir_pairs: list[tuple[int, int]] = []
    for dp in dir_pairs:
        if dp not in unique_dir_pairs:
            unique_dir_pairs.append(dp)

    # Try to verify every encrypted vector that includes wire packet + key/pin/token material
    verifiable_entries: list[tuple[dict[str, Any], bytes, Optional[bytes]]] = []
    for entry in encrypted_entries:
        raw: Optional[bytes] = None
        if isinstance(entry.get("file"), str):
            p = vectors_dir / entry["file"]
            if p.is_file():
                raw = p.read_bytes()
        elif isinstance(entry.get("path"), str):
            p = vectors_dir / entry["path"]
            if p.is_file():
                raw = p.read_bytes()
        elif isinstance(entry.get("hex"), str):
            raw = bytes.fromhex(entry["hex"])
        elif isinstance(entry.get("raw_hex"), str):
            raw = bytes.fromhex(entry["raw_hex"])

        if raw is None:
            raise CryptoSpecError(
                f"Encrypted golden vector missing binary payload: {entry.get('name', entry)}"
            )
        if len(raw) < 24 + AEAD_TAG_LEN:
            raise CryptoSpecError(
                f"Encrypted golden vector too short ({len(raw)}B): {entry.get('name', entry)}"
            )
        expected_sha = entry.get("sha256")
        if isinstance(expected_sha, str) and expected_sha:
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha.lower() != expected_sha.lower():
                raise CryptoSpecError(
                    f"Encrypted golden vector {entry.get('name')} sha256 mismatch: "
                    f"expected {expected_sha}, got {actual_sha}"
                )

        # Resolve expected plaintext payload from plaintext_file (raw[24:]) or plaintext_hex
        expected_pt = _decode_hex_field(entry, "plaintext_hex", "expected_plaintext_hex")
        if expected_pt is None and isinstance(entry.get("plaintext_file"), str):
            pt_path = vectors_dir / entry["plaintext_file"]
            if not pt_path.is_file():
                raise CryptoSpecError(
                    f"Encrypted golden vector {entry.get('name')} missing plaintext_file: {pt_path}"
                )
            pt_raw = pt_path.read_bytes()
            expected_pt_sha = entry.get("plaintext_sha256")
            if isinstance(expected_pt_sha, str) and expected_pt_sha:
                actual_pt_sha = hashlib.sha256(pt_raw).hexdigest()
                if actual_pt_sha.lower() != expected_pt_sha.lower():
                    raise CryptoSpecError(
                        f"Plaintext file {pt_path.name} sha256 mismatch: "
                        f"expected {expected_pt_sha}, got {actual_pt_sha}"
                    )
            if len(pt_raw) < 24 or pt_raw[:2] != b"SL":
                raise CryptoSpecError(
                    f"Plaintext file {pt_path.name} is not a framed ScreenLink v1 packet"
                )
            expected_pt = pt_raw[24:]

        # Verify if the vector supplies key, PIN+nonces, or session_token+nonces
        has_key = _decode_hex_field(entry, "aead_key_hex", "key_hex", "derived_key_hex") is not None
        has_nonces = (
            _decode_hex_field(entry, "session_nonce_hex", "session_nonce") is not None
            and _decode_hex_field(entry, "client_nonce_hex", "client_nonce") is not None
        )
        has_pin = isinstance(entry.get("pin"), str) and has_nonces
        has_token = (
            _decode_hex_field(entry, "session_token_hex", "session_token") is not None
            and has_nonces
        )
        if has_key or has_pin or has_token:
            verifiable_entries.append((entry, raw, expected_pt))

    if not verifiable_entries:
        return None

    for info in infos:
        for ikm_is_pin in (True, False):
            for aad_mode in aad_modes:
                for dir_c2h, dir_h2c in unique_dir_pairs:
                    cand = CryptoProfile(
                        hkdf_info=info,
                        hkdf_ikm_is_pin_hash=ikm_is_pin,
                        dir_client_to_host=dir_c2h,
                        dir_host_to_client=dir_h2c,
                        aad_mode=aad_mode,
                        token_auth_mode=base_profile.token_auth_mode,
                        source="verified-golden-vector",
                    )
                    if _profile_decrypts_all(cand, verifiable_entries):
                        return cand

    raise CryptoSpecError(
        "Failed to decrypt encrypted golden vector(s) in protocol/vectors/manifest.json "
        "using any documented ScreenLink v1 CryptoProfile"
    )


def _profile_decrypts_all(
    profile: CryptoProfile,
    entries: list[tuple[dict[str, Any], bytes, Optional[bytes]]],
) -> bool:
    for entry, raw, expected_pt in entries:
        header = raw[:24]
        _magic, _ver, _mt, flags, channel, _res, seq, _ts, plen = struct.unpack(
            "!HBBBBHIQI", header
        )
        if not (flags & 0x04) or len(raw) != 24 + plen:
            return False
        ct_tag = raw[24:]

        s_nonce = _decode_hex_field(entry, "session_nonce_hex", "session_nonce")
        c_nonce = _decode_hex_field(entry, "client_nonce_hex", "client_nonce")
        token_secret = _decode_hex_field(entry, "session_token_hex", "session_token")
        pin_val = entry.get("pin")
        derived_key_hint = _decode_hex_field(entry, "derived_key_hex")
        explicit_key = _decode_hex_field(entry, "aead_key_hex", "key_hex")

        if isinstance(pin_val, str) and s_nonce is not None and c_nonce is not None:
            key = derive_aead_key(pin_val, s_nonce, c_nonce, profile=profile)
            if derived_key_hint is not None and key != derived_key_hint:
                return False
        elif token_secret is not None and s_nonce is not None and c_nonce is not None:
            key = derive_aead_key_from_secret(token_secret, s_nonce, c_nonce, profile=profile)
            if derived_key_hint is not None and key != derived_key_hint:
                return False
        elif explicit_key is not None:
            key = explicit_key
        elif derived_key_hint is not None:
            key = derived_key_hint
        else:
            return False

        # Strictly bind logical direction (h2c -> dir_host_to_client, c2h -> dir_client_to_host)
        logical_dir = _infer_logical_direction(entry)
        direction_hint = entry.get("direction")
        if logical_dir == "h2c":
            if isinstance(direction_hint, int) and direction_hint != profile.dir_host_to_client:
                return False
            dirs = [profile.dir_host_to_client]
        elif logical_dir == "c2h":
            if isinstance(direction_hint, int) and direction_hint != profile.dir_client_to_host:
                return False
            dirs = [profile.dir_client_to_host]
        elif isinstance(direction_hint, int):
            if direction_hint not in (profile.dir_client_to_host, profile.dir_host_to_client):
                return False
            dirs = [direction_hint]
        else:
            dirs = [profile.dir_client_to_host, profile.dir_host_to_client]

        aad = profile.compute_aad(header)
        expected_aad = _decode_hex_field(entry, "aad_hex")
        if expected_aad is not None and aad != expected_aad:
            return False
        expected_nonce = _decode_hex_field(entry, "nonce_hex")

        matched = False
        for d in dirs:
            nonce = build_aead_nonce(channel, seq, d)
            if expected_nonce is not None and nonce != expected_nonce:
                continue
            try:
                pt = chacha20_poly1305_decrypt(key, nonce, ct_tag, aad=aad)
            except AeadAuthError:
                continue
            if expected_pt is None or pt == expected_pt:
                matched = True
                break
        if not matched:
            return False
    return True


def pin_key(pin: str) -> bytes:
    """Compute SHA-256(pin.encode('utf-8')) (32 bytes)."""
    return hashlib.sha256(pin.encode("utf-8")).digest()


def compute_pin_hmac(pin: str, session_nonce: bytes, client_nonce: bytes) -> bytes:
    """Compute ScreenLink v1 PIN challenge HMAC-SHA256(SHA256(pin), session_nonce || client_nonce)."""
    if len(session_nonce) != 32:
        raise ValueError(f"session_nonce must be 32 bytes, got {len(session_nonce)}")
    if len(client_nonce) != 32:
        raise ValueError(f"client_nonce must be 32 bytes, got {len(client_nonce)}")
    return hmac.new(pin_key(pin), session_nonce + client_nonce, hashlib.sha256).digest()


def verify_pin_hmac(
    pin: str,
    session_nonce: bytes,
    client_nonce: bytes,
    mac: bytes,
) -> bool:
    """Constant-time verification of ScreenLink v1 PIN HMAC-SHA256."""
    if len(mac) != 32:
        return False
    expected = compute_pin_hmac(pin, session_nonce, client_nonce)
    return hmac.compare_digest(expected, mac)


def compute_token_hmac(
    session_token: bytes,
    session_nonce: bytes,
    client_nonce: bytes,
) -> bytes:
    """Compute reconnect HMAC-SHA256(session_token, session_nonce || client_nonce)."""
    if len(session_token) != 32:
        raise ValueError(f"session_token must be 32 bytes, got {len(session_token)}")
    if len(session_nonce) != 32 or len(client_nonce) != 32:
        raise ValueError("session_nonce and client_nonce must each be 32 bytes")
    return hmac.new(session_token, session_nonce + client_nonce, hashlib.sha256).digest()


def derive_aead_key_from_secret(
    secret_key: bytes,
    session_nonce: bytes,
    client_nonce: bytes,
    profile: Optional[CryptoProfile] = None,
) -> bytes:
    """Derive 32-byte ChaCha20-Poly1305 key via HKDF-SHA256."""
    if len(secret_key) != 32:
        raise ValueError(f"secret_key must be 32 bytes, got {len(secret_key)}")
    if len(session_nonce) != 32 or len(client_nonce) != 32:
        raise ValueError("session_nonce and client_nonce must each be 32 bytes")
    prof = profile or CryptoProfile()
    nonces = session_nonce + client_nonce
    if prof.hkdf_ikm_is_pin_hash:
        return hkdf_sha256(ikm=secret_key, salt=nonces, info=prof.hkdf_info, length=32)
    return hkdf_sha256(ikm=nonces, salt=secret_key, info=prof.hkdf_info, length=32)


def derive_aead_key(
    pin: str,
    session_nonce: bytes,
    client_nonce: bytes,
    profile: Optional[CryptoProfile] = None,
) -> bytes:
    """Derive 32-byte AEAD session key from PIN + session_nonce + client_nonce."""
    return derive_aead_key_from_secret(
        pin_key(pin), session_nonce, client_nonce, profile=profile
    )


def build_aead_nonce(channel: int, seq: int, direction: int) -> bytes:
    """Build 12-byte ScreenLink v1 AEAD nonce: [channel, 0, 0, 0, seq_be_4, direction_4]."""
    if not (0 <= channel <= 0xFF):
        raise ValueError(f"channel out of u8 range: {channel}")
    if not (0 <= seq <= 0xFFFFFFFF):
        raise ValueError(f"seq out of u32 range: {seq}")
    if not (0 <= direction <= 0xFFFFFFFF):
        raise ValueError(f"direction out of u32 range: {direction}")
    return struct.pack("!B3xII", channel, seq, direction)
