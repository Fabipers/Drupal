use crate::header::{
    FrameHeader, TransportKind, AEAD_TAG_LEN, FLAG_ENCRYPTED, MAX_UDP_WIRE_PAYLOAD_LEN,
};
use crate::messages::RawFrame;
use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Required PIN length (6 ASCII decimal digits).
pub const PIN_LENGTH: usize = 6;
/// Length of `session_nonce` and `client_nonce` in bytes.
pub const NONCE_LEN: usize = 32;
/// Length of persistent reconnect `session_token` in bytes.
pub const SESSION_TOKEN_LEN: usize = 32;
/// Length of HMAC-SHA256 authentication tag in bytes.
pub const HMAC_LEN: usize = 32;
/// Length of ChaCha20-Poly1305 symmetric key in bytes.
pub const AEAD_KEY_LEN: usize = 32;
/// Length of RFC 8439 ChaCha20-Poly1305 nonce in bytes.
pub const AEAD_NONCE_LEN: usize = 12;
/// Domain-separation info string for HKDF-SHA256 session AEAD key derivation.
pub const HKDF_INFO_AEAD_KEY: &[u8] = b"screenlink-v1-aead-key";

type HmacSha256 = Hmac<Sha256>;

/// Cryptographic and authentication errors (`PROTO-04`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("invalid PIN: must be exactly 6 ASCII digits")]
    InvalidPin,

    #[error("invalid nonce: all-zero 32-byte nonce is forbidden")]
    InvalidNonce,

    #[error("invalid session token: all-zero 32-byte token is forbidden")]
    InvalidToken,

    #[error("HKDF key derivation failed")]
    KeyDerivationFailed,

    #[error("AEAD nonce space exhausted (seq == u32::MAX); session rekey required")]
    NonceExhausted,

    #[error("frame does not have FLAG_ENCRYPTED set")]
    NotEncrypted,

    #[error("frame already has FLAG_ENCRYPTED set")]
    AlreadyEncrypted,

    #[error("ciphertext payload too short or mismatched length (minimum 16 bytes for Poly1305 tag)")]
    InvalidCiphertextLength,

    #[error("encrypted payload size {0} exceeds channel cap {1}")]
    PayloadTooLarge(usize, usize),

    #[error("AEAD authentication failed (invalid key, nonce, AAD, or tampered ciphertext)")]
    AuthenticationFailed,
}

/// 256-bit ChaCha20-Poly1305 session key with automatic zeroization on drop,
/// redacted `Debug` formatting, and constant-time equality comparison.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey([u8; AEAD_KEY_LEN]);

impl SessionKey {
    pub const fn new(bytes: [u8; AEAD_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; AEAD_KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(<REDACTED>)")
    }
}

impl PartialEq for SessionKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for SessionKey {}

/// Packet direction component of the deterministic 12-byte AEAD nonce.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    HostToClient = 0,
    ClientToHost = 1,
}

impl Direction {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

fn ensure_nonzero(buf: &[u8; 32], err: CryptoError) -> Result<(), CryptoError> {
    if bool::from(buf.ct_eq(&[0u8; 32])) {
        Err(err)
    } else {
        Ok(())
    }
}

/// Validates that `pin` consists of exactly 6 ASCII digits (`'0'..='9'`).
pub fn validate_pin(pin: &str) -> Result<(), CryptoError> {
    if pin.len() == PIN_LENGTH && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(CryptoError::InvalidPin)
    }
}

/// Generates a uniformly random 6-digit ASCII PIN using `OsRng` rejection sampling (zero modulo bias).
pub fn generate_pin() -> String {
    const MODULUS: u32 = 1_000_000;
    const LIMIT: u32 = (u32::MAX / MODULUS) * MODULUS;
    loop {
        let val = OsRng.next_u32();
        if val < LIMIT {
            return format!("{:06}", val % MODULUS);
        }
    }
}

/// Derives the 32-byte PIN key material `SHA256(pin.as_bytes())`.
pub fn derive_pin_key(pin: &str) -> Result<[u8; 32], CryptoError> {
    validate_pin(pin)?;
    Ok(sha256_bytes(pin.as_bytes()))
}

/// Generates a non-zero 32-byte CSPRNG nonce via `OsRng`.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut buf = [0u8; NONCE_LEN];
    loop {
        OsRng.fill_bytes(&mut buf);
        if ensure_nonzero(&buf, CryptoError::InvalidNonce).is_ok() {
            return buf;
        }
    }
}

/// Generates a non-zero 32-byte CSPRNG reconnect session token via `OsRng`.
pub fn generate_session_token() -> [u8; SESSION_TOKEN_LEN] {
    let mut buf = [0u8; SESSION_TOKEN_LEN];
    loop {
        OsRng.fill_bytes(&mut buf);
        if ensure_nonzero(&buf, CryptoError::InvalidToken).is_ok() {
            return buf;
        }
    }
}

fn compute_hmac_challenge(
    key: &[u8; 32],
    session_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
) -> Result<[u8; HMAC_LEN], CryptoError> {
    ensure_nonzero(session_nonce, CryptoError::InvalidNonce)?;
    ensure_nonzero(client_nonce, CryptoError::InvalidNonce)?;

    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key).map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(session_nonce);
    mac.update(client_nonce);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; HMAC_LEN];
    out.copy_from_slice(&result);
    Ok(out)
}

/// Computes `HMAC-SHA256(key = SHA256(pin), msg = session_nonce || client_nonce)`.
pub fn compute_pin_challenge_mac(
    pin: &str,
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<[u8; HMAC_LEN], CryptoError> {
    let pin_key = Zeroizing::new(derive_pin_key(pin)?);
    compute_hmac_challenge(&pin_key, session_nonce, client_nonce)
}

/// Verifies a PIN challenge-response MAC in constant time.
pub fn verify_pin_challenge_mac(
    pin: &str,
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
    provided_mac: &[u8; HMAC_LEN],
) -> Result<bool, CryptoError> {
    let expected = compute_pin_challenge_mac(pin, session_nonce, client_nonce)?;
    Ok(bool::from(expected.ct_eq(provided_mac)))
}

/// Computes `HMAC-SHA256(key = session_token, msg = session_nonce || client_nonce)`.
pub fn compute_token_challenge_mac(
    session_token: &[u8; SESSION_TOKEN_LEN],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<[u8; HMAC_LEN], CryptoError> {
    ensure_nonzero(session_token, CryptoError::InvalidToken)?;
    compute_hmac_challenge(session_token, session_nonce, client_nonce)
}

/// Verifies a session-token reconnect challenge-response MAC in constant time.
pub fn verify_token_challenge_mac(
    session_token: &[u8; SESSION_TOKEN_LEN],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
    provided_mac: &[u8; HMAC_LEN],
) -> Result<bool, CryptoError> {
    let expected = compute_token_challenge_mac(session_token, session_nonce, client_nonce)?;
    Ok(bool::from(expected.ct_eq(provided_mac)))
}

/// Matches `provided_mac` against a list of paired `(id, session_token)` candidates.
///
/// Always evaluates EVERY candidate without early return to avoid leaking token slot position
/// via timing side channels.
pub fn match_token_challenge<'a, T>(
    candidates: &'a [(T, [u8; SESSION_TOKEN_LEN])],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
    provided_mac: &[u8; HMAC_LEN],
) -> Result<Option<&'a T>, CryptoError> {
    ensure_nonzero(session_nonce, CryptoError::InvalidNonce)?;
    ensure_nonzero(client_nonce, CryptoError::InvalidNonce)?;

    let mut matched_idx: Option<usize> = None;
    for (idx, (_, token)) in candidates.iter().enumerate() {
        if ensure_nonzero(token, CryptoError::InvalidToken).is_err() {
            continue;
        }
        let expected = compute_hmac_challenge(token, session_nonce, client_nonce)?;
        let is_eq = bool::from(expected.ct_eq(provided_mac));
        if is_eq && matched_idx.is_none() {
            matched_idx = Some(idx);
        }
    }

    Ok(matched_idx.map(|i| &candidates[i].0))
}

fn derive_aead_key_internal(
    ikm: &[u8; 32],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<(Zeroizing<[u8; 32]>, SessionKey), CryptoError> {
    ensure_nonzero(session_nonce, CryptoError::InvalidNonce)?;
    ensure_nonzero(client_nonce, CryptoError::InvalidNonce)?;

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(session_nonce);
    salt[32..].copy_from_slice(client_nonce);

    let (mut prk_ga, hk) = Hkdf::<Sha256>::extract(Some(&salt), ikm);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&prk_ga);
    prk_ga.as_mut_slice().zeroize();

    let mut okm = Zeroizing::new([0u8; AEAD_KEY_LEN]);
    hk.expand(HKDF_INFO_AEAD_KEY, okm.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok((prk, SessionKey::new(*okm)))
}

/// Derives the HKDF-SHA256 pseudorandom key (PRK) and 32-byte `SessionKey` from `ikm`
/// using `salt = session_nonce || client_nonce` and `info = b"screenlink-v1-aead-key"`.
pub fn derive_aead_key_with_prk(
    ikm: &[u8; 32],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<([u8; 32], SessionKey), CryptoError> {
    let (prk, key) = derive_aead_key_internal(ikm, session_nonce, client_nonce)?;
    Ok((*prk, key))
}

/// Derives a 32-byte `SessionKey` via RFC 5869 HKDF-SHA256 from 32-byte IKM and nonces.
pub fn derive_aead_key_from_ikm(
    ikm: &[u8; 32],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<SessionKey, CryptoError> {
    let (_prk, key) = derive_aead_key_internal(ikm, session_nonce, client_nonce)?;
    Ok(key)
}

/// Derives a 32-byte `SessionKey` from a validated 6-digit PIN (`ikm = SHA256(pin)`).
pub fn derive_aead_key_from_pin(
    pin: &str,
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<SessionKey, CryptoError> {
    let pin_key = Zeroizing::new(derive_pin_key(pin)?);
    derive_aead_key_from_ikm(&pin_key, session_nonce, client_nonce)
}

/// Derives a 32-byte `SessionKey` from a non-zero 32-byte reconnect `session_token`.
pub fn derive_aead_key_from_token(
    session_token: &[u8; SESSION_TOKEN_LEN],
    session_nonce: &[u8; NONCE_LEN],
    client_nonce: &[u8; NONCE_LEN],
) -> Result<SessionKey, CryptoError> {
    ensure_nonzero(session_token, CryptoError::InvalidToken)?;
    derive_aead_key_from_ikm(session_token, session_nonce, client_nonce)
}

/// Builds the deterministic 12-byte RFC 8439 ChaCha20-Poly1305 nonce:
/// `[channel, 0x00, 0x00, 0x00, seq_be[4], direction_be[4]]`.
///
/// Rejects `seq == u32::MAX` with `CryptoError::NonceExhausted` to prevent sequence wraparound
/// and catastrophic nonce reuse under the same session key.
pub fn build_aead_nonce(
    channel: u8,
    seq: u32,
    direction: Direction,
) -> Result<[u8; AEAD_NONCE_LEN], CryptoError> {
    if seq == u32::MAX {
        return Err(CryptoError::NonceExhausted);
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[0] = channel;
    nonce[4..8].copy_from_slice(&seq.to_be_bytes());
    nonce[8..12].copy_from_slice(&direction.as_u32().to_be_bytes());
    Ok(nonce)
}

/// RFC 8439 ChaCha20-Poly1305 AEAD packet cipher bound to a `SessionKey`.
#[derive(Clone)]
pub struct AeadCipher {
    key: SessionKey,
}

impl std::fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadCipher(<REDACTED>)")
    }
}

impl AeadCipher {
    pub const fn new(key: SessionKey) -> Self {
        Self { key }
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(self.key.as_bytes().into())
    }

    /// Encrypts `plaintext` using `wire_header` as exact 24-byte big-endian AAD.
    ///
    /// Requires `wire_header.flags.is_encrypted()` and `wire_header.payload_len == plaintext.len() + 16`.
    pub fn encrypt_payload(
        &self,
        wire_header: &FrameHeader,
        plaintext: &[u8],
        direction: Direction,
    ) -> Result<Vec<u8>, CryptoError> {
        if !wire_header.flags.is_encrypted() {
            return Err(CryptoError::NotEncrypted);
        }
        let expected_wire_len = plaintext
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(CryptoError::InvalidCiphertextLength)?;
        if wire_header.payload_len as usize != expected_wire_len {
            return Err(CryptoError::InvalidCiphertextLength);
        }

        let nonce_bytes = build_aead_nonce(wire_header.channel.as_u8(), wire_header.seq, direction)?;
        let nonce = Nonce::from(nonce_bytes);
        let aad = wire_header.encode();

        self.cipher()
            .encrypt(
                &nonce,
                AeadPayload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    /// Decrypts and authenticates `ciphertext_and_tag` using `wire_header` as exact 24-byte AAD.
    pub fn decrypt_payload(
        &self,
        wire_header: &FrameHeader,
        ciphertext_and_tag: &[u8],
        direction: Direction,
    ) -> Result<Vec<u8>, CryptoError> {
        if !wire_header.flags.is_encrypted() {
            return Err(CryptoError::NotEncrypted);
        }
        if ciphertext_and_tag.len() < AEAD_TAG_LEN
            || wire_header.payload_len as usize != ciphertext_and_tag.len()
        {
            return Err(CryptoError::InvalidCiphertextLength);
        }

        let nonce_bytes = build_aead_nonce(wire_header.channel.as_u8(), wire_header.seq, direction)?;
        let nonce = Nonce::from(nonce_bytes);
        let aad = wire_header.encode();

        self.cipher()
            .decrypt(
                &nonce,
                AeadPayload {
                    msg: ciphertext_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    /// Encrypts a plaintext `RawFrame` enforcing `transport` payload caps (TCP channel cap or UDP 1336B wire payload cap).
    pub fn encrypt_frame_for_transport(
        &self,
        frame: &RawFrame,
        direction: Direction,
        transport: TransportKind,
    ) -> Result<RawFrame, CryptoError> {
        if frame.header.flags.is_encrypted() {
            return Err(CryptoError::AlreadyEncrypted);
        }
        if frame.header.seq == u32::MAX {
            return Err(CryptoError::NonceExhausted);
        }

        let max_wire = match transport {
            TransportKind::Tcp => frame.header.channel.max_tcp_plaintext() + AEAD_TAG_LEN,
            TransportKind::Udp => MAX_UDP_WIRE_PAYLOAD_LEN,
        };
        let encrypted_len = frame
            .payload
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(CryptoError::PayloadTooLarge(usize::MAX, max_wire))?;
        if encrypted_len > max_wire {
            return Err(CryptoError::PayloadTooLarge(encrypted_len, max_wire));
        }

        let mut wire_header = frame.header;
        wire_header.flags = wire_header.flags.with(FLAG_ENCRYPTED);
        wire_header.payload_len = encrypted_len as u32;

        let ciphertext = self.encrypt_payload(&wire_header, &frame.payload, direction)?;
        Ok(RawFrame {
            header: wire_header,
            payload: ciphertext,
        })
    }

    /// Encrypts a plaintext `RawFrame` enforcing TCP channel caps.
    pub fn encrypt_frame(
        &self,
        frame: &RawFrame,
        direction: Direction,
    ) -> Result<RawFrame, CryptoError> {
        self.encrypt_frame_for_transport(frame, direction, TransportKind::Tcp)
    }

    /// Decrypts an encrypted `RawFrame`, clearing `FLAG_ENCRYPTED` and restoring plaintext `payload_len`.
    pub fn decrypt_frame(
        &self,
        frame: &RawFrame,
        direction: Direction,
    ) -> Result<RawFrame, CryptoError> {
        let plaintext = self.decrypt_payload(&frame.header, &frame.payload, direction)?;
        let mut plain_header = frame.header;
        plain_header.flags = plain_header.flags.without(FLAG_ENCRYPTED);
        plain_header.payload_len = plaintext.len() as u32;
        Ok(RawFrame {
            header: plain_header,
            payload: plaintext,
        })
    }
}

/// Computes raw 32-byte SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes lowercase 64-character hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Computes raw 32-byte SHA-256 anti-echo hash of UTF-8 clipboard text.
pub fn clipboard_sha256(text: &str) -> [u8; 32] {
    sha256_bytes(text.as_bytes())
}

/// Computes lowercase 64-character hex SHA-256 anti-echo hash of UTF-8 clipboard text.
pub fn clipboard_sha256_hex(text: &str) -> String {
    hex::encode(clipboard_sha256(text))
}
