use crate::header::{
    FrameFlags, FrameHeader, MessageType, AEAD_TAG_LEN, FLAG_CODEC_CONFIG, FLAG_END_OF_FRAME,
    FLAG_FRAGMENTED, FLAG_KEYFRAME, HEADER_LEN, MAX_UDP_PAYLOAD, MAX_VIDEO_FRAME,
    VIDEO_FRAME_SUBHEADER_LEN,
};
use crate::messages::VideoFramePayload;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use thiserror::Error;

/// Default incomplete UDP frame reassembly timeout (50 ms).
pub const DEFAULT_FRAME_TIMEOUT_US: u64 = 50_000;

/// Default minimum interval between consecutive `IDR_REQUEST` messages (150 ms).
pub const DEFAULT_IDR_MIN_INTERVAL_US: u64 = 150_000;

/// Errors returned by UDP media fragmentation, reassembly, and Annex-B/AVCC normalization.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MediaError {
    #[error("invalid max_udp_payload {provided}: must be in {min}..={max}")]
    InvalidMaxUdpPayload {
        provided: usize,
        min: usize,
        max: usize,
    },

    #[error("video frame payload must be non-empty")]
    EmptyVideoFrame,

    #[error("video frame length {len} exceeds MAX_VIDEO_FRAME ({max})")]
    FrameTooLarge { len: usize, max: usize },

    #[error("video frame requires {needed} fragments, exceeding u16::MAX ({max})")]
    TooManyFragments { needed: usize, max: u16 },

    #[error("fragment count must be >= 1")]
    ZeroFragCount,

    #[error("fragment index {frag_idx} out of bounds for frag_count {frag_count}")]
    FragIdxOutOfBounds { frag_idx: u16, frag_count: u16 },

    #[error("fragment NALU slice must be non-empty")]
    EmptyFragment,

    #[error("inconsistent fragment metadata for frame_id {frame_id}")]
    InconsistentFragmentMetadata { frame_id: u32 },

    #[error("malformed H.264/HEVC NALU header")]
    MalformedNaluHeader,

    #[error("invalid AVCC/HVCC length_size {0}: expected 1, 2, or 4")]
    InvalidAvccLengthSize(usize),

    #[error("parameter set slice must be non-empty")]
    EmptyParameterSet,

    #[error("truncated AVCC length prefix at offset {offset}: {remaining} bytes left, expected {expected}")]
    TruncatedAvccLength {
        offset: usize,
        remaining: usize,
        expected: usize,
    },

    #[error("zero-length AVCC NALU at offset {offset}")]
    ZeroLengthAvccNalu { offset: usize },

    #[error("truncated AVCC NALU at offset {offset}: declared {declared} bytes, only {remaining} left")]
    TruncatedAvccNalu {
        offset: usize,
        declared: usize,
        remaining: usize,
    },
}

/// Metadata describing an encoded video access unit prior to UDP fragmentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFrameMeta {
    pub frame_id: u32,
    pub capture_pts_us: u64,
    pub encode_us: u32,
    pub is_keyframe: bool,
    pub has_codec_config: bool,
}

/// Single fragmented `VIDEO_FRAME` unit ready for framing (and optional AEAD encryption).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFragment {
    /// Plaintext header flags computed for this fragment (AEAD layer adds `FLAG_ENCRYPTED`).
    pub flags: FrameFlags,
    pub payload: VideoFramePayload,
}

/// MTU-safe UDP video frame fragmenter enforcing `total UDP datagram <= MAX_UDP_PAYLOAD (1360 B)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpVideoFragmenter {
    max_udp_payload: usize,
    encrypted: bool,
}

impl UdpVideoFragmenter {
    /// Creates a fragmenter using the canonical `MAX_UDP_PAYLOAD = 1360` byte total datagram budget.
    pub const fn new(encrypted: bool) -> Self {
        Self {
            max_udp_payload: MAX_UDP_PAYLOAD,
            encrypted,
        }
    }

    /// Creates a fragmenter with a custom total UDP datagram budget (`<= MAX_UDP_PAYLOAD`).
    pub fn with_max_udp_payload(max_udp_payload: usize, encrypted: bool) -> Result<Self, MediaError> {
        let overhead = HEADER_LEN + VIDEO_FRAME_SUBHEADER_LEN + if encrypted { AEAD_TAG_LEN } else { 0 };
        let min = overhead + 1;
        if max_udp_payload < min || max_udp_payload > MAX_UDP_PAYLOAD {
            return Err(MediaError::InvalidMaxUdpPayload {
                provided: max_udp_payload,
                min,
                max: MAX_UDP_PAYLOAD,
            });
        }
        Ok(Self {
            max_udp_payload,
            encrypted,
        })
    }

    /// Maximum total UDP datagram byte budget configured on this fragmenter.
    #[inline]
    pub const fn max_udp_payload(&self) -> usize {
        self.max_udp_payload
    }

    /// Whether this fragmenter reserves 16 bytes for ChaCha20-Poly1305 AEAD tag overhead.
    #[inline]
    pub const fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Maximum `nalu_bytes` length per fragment (`1316` plain, `1300` encrypted by default).
    #[inline]
    pub const fn max_nalu_chunk_len(&self) -> usize {
        self.max_udp_payload
            - HEADER_LEN
            - VIDEO_FRAME_SUBHEADER_LEN
            - if self.encrypted { AEAD_TAG_LEN } else { 0 }
    }

    /// Splits an Annex-B video frame into one or more MTU-safe `VideoFragment`s.
    pub fn fragment(
        &self,
        meta: VideoFrameMeta,
        nalu_bytes: &[u8],
    ) -> Result<Vec<VideoFragment>, MediaError> {
        if nalu_bytes.is_empty() {
            return Err(MediaError::EmptyVideoFrame);
        }
        if nalu_bytes.len() > MAX_VIDEO_FRAME {
            return Err(MediaError::FrameTooLarge {
                len: nalu_bytes.len(),
                max: MAX_VIDEO_FRAME,
            });
        }

        let chunk_size = self.max_nalu_chunk_len();
        let frag_count_usize = nalu_bytes.len().div_ceil(chunk_size);
        if frag_count_usize > usize::from(u16::MAX) {
            return Err(MediaError::TooManyFragments {
                needed: frag_count_usize,
                max: u16::MAX,
            });
        }
        let frag_count = frag_count_usize as u16;

        let mut base_bits = 0u8;
        if meta.is_keyframe {
            base_bits |= FLAG_KEYFRAME;
        }
        if meta.has_codec_config {
            base_bits |= FLAG_CODEC_CONFIG;
        }
        if frag_count > 1 {
            base_bits |= FLAG_FRAGMENTED;
        }

        let mut out = Vec::with_capacity(frag_count_usize);
        for (idx, chunk) in nalu_bytes.chunks(chunk_size).enumerate() {
            let frag_idx = idx as u16;
            let bits = if frag_idx == frag_count - 1 {
                base_bits | FLAG_END_OF_FRAME
            } else {
                base_bits
            };
            out.push(VideoFragment {
                flags: FrameFlags::from_bits(bits),
                payload: VideoFramePayload {
                    frame_id: meta.frame_id,
                    frag_idx,
                    frag_count,
                    capture_pts_us: meta.capture_pts_us,
                    encode_us: meta.encode_us,
                    nalu_bytes: chunk.to_vec(),
                },
            });
        }

        Ok(out)
    }

    /// Convenience helper that fragments `nalu_bytes` and pairs each fragment with a `FrameHeader`
    /// carrying monotonically incrementing `seq` numbers.
    pub fn fragment_packets(
        &self,
        meta: VideoFrameMeta,
        nalu_bytes: &[u8],
        seq_counter: &mut u32,
    ) -> Result<Vec<(FrameHeader, VideoFramePayload)>, MediaError> {
        let fragments = self.fragment(meta, nalu_bytes)?;
        let mut packets = Vec::with_capacity(fragments.len());
        for frag in fragments {
            let payload_len = (VIDEO_FRAME_SUBHEADER_LEN + frag.payload.nalu_bytes.len()) as u32;
            let header = FrameHeader::new(
                MessageType::VideoFrame,
                frag.flags,
                *seq_counter,
                meta.capture_pts_us,
                payload_len,
            );
            *seq_counter = seq_counter.wrapping_add(1);
            packets.push((header, frag.payload));
        }
        Ok(packets)
    }
}

/// Compares two wrapping `u32` frame IDs using RFC 1982 signed 32-bit serial arithmetic.
///
/// - `Ordering::Greater`: `candidate` is newer than `reference` (`1..=2^31 - 1` ahead mod `2^32`).
/// - `Ordering::Equal`: `candidate == reference`.
/// - `Ordering::Less`: `candidate` is older than `reference` (including exact half-space `0x8000_0000`).
#[inline]
pub fn frame_id_cmp(candidate: u32, reference: u32) -> Ordering {
    let diff = candidate.wrapping_sub(reference) as i32;
    diff.cmp(&0)
}

/// Deterministic rate limiter throttling `IDR_REQUEST` emission or forced encoder IDRs
/// (default: at most 1 request per 150 ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdrRateLimiter {
    min_interval_us: u64,
    last_request_us: Option<u64>,
}

impl IdrRateLimiter {
    pub const fn new(min_interval_us: u64) -> Self {
        Self {
            min_interval_us,
            last_request_us: None,
        }
    }

    /// Attempts to acquire a rate-limit slot at monotonic timestamp `now_us`.
    /// Returns `true` if an `IDR_REQUEST` may be emitted now.
    pub fn try_acquire(&mut self, now_us: u64) -> bool {
        match self.last_request_us {
            None => {
                self.last_request_us = Some(now_us);
                true
            }
            Some(prev) => {
                if now_us < prev {
                    return false;
                }
                if now_us - prev >= self.min_interval_us {
                    self.last_request_us = Some(now_us);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Remaining cooldown in microseconds before the next `try_acquire` will succeed.
    pub fn remaining_cooldown_us(&self, now_us: u64) -> u64 {
        match self.last_request_us {
            None => 0,
            Some(prev) => self
                .min_interval_us
                .saturating_sub(now_us.saturating_sub(prev)),
        }
    }

    /// Resets the limiter so the next `try_acquire` succeeds immediately.
    pub fn reset(&mut self) {
        self.last_request_us = None;
    }
}

impl Default for IdrRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_IDR_MIN_INTERVAL_US)
    }
}

/// Complete, ordered Annex-B video frame emitted by `UdpVideoReassembler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledFrame {
    pub frame_id: u32,
    pub capture_pts_us: u64,
    pub encode_us: u32,
    pub is_keyframe: bool,
    pub has_codec_config: bool,
    pub data: Vec<u8>,
}

/// Reason why a frame was discarded and keyframe recovery was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Active incomplete frame was superseded by a newer `frame_id`.
    IncompleteSuperseded { newer_frame_id: u32 },
    /// One or more entire frames were missing between `last_completed` and a non-keyframe.
    FrameGap {
        expected_frame_id: u32,
        received_frame_id: u32,
    },
    /// Active incomplete frame exceeded `frame_timeout_us`.
    Timeout,
}

/// Outcome returned by `UdpVideoReassembler::push_fragment` and `check_timeout`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassembleEvent {
    /// Fragment accepted into the single active slot; more fragments needed.
    FragmentBuffered {
        frame_id: u32,
        received: u16,
        frag_count: u16,
    },
    /// All fragments arrived; frame is complete and ready for `MediaCodec`.
    FrameComplete(ReassembledFrame),
    /// Duplicate `frag_idx` for active frame safely ignored.
    DuplicateIgnored { frame_id: u32, frag_idx: u16 },
    /// Stale fragment (older than active/completed/seen `frame_id`) silently dropped.
    IgnoredStale { frame_id: u32 },
    /// Incomplete frame discarded or frame gap detected; `needs_idr` is now `true`.
    /// Caller MUST send `IDR_REQUEST` over TCP Control if `should_send_idr == true`.
    FrameDroppedNeedIdr {
        dropped_frame_id: u32,
        last_good_frame_id: u32,
        reason: DropReason,
        should_send_idr: bool,
    },
    /// Non-keyframe dropped while awaiting keyframe recovery (`needs_idr == true`).
    SuppressedAwaitingIdr {
        frame_id: u32,
        last_good_frame_id: u32,
        should_send_idr: bool,
    },
}

/// Cumulative diagnostic counters for `UdpVideoReassembler`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReassemblerStats {
    pub frames_completed: u64,
    pub frames_dropped: u64,
    pub frames_timed_out: u64,
    pub duplicate_fragments: u64,
    pub stale_fragments: u64,
    pub suppressed_non_keyframes: u64,
    pub idr_requests_triggered: u64,
}

struct ActiveFrame {
    frame_id: u32,
    frag_count: u16,
    capture_pts_us: u64,
    encode_us: u32,
    is_keyframe: bool,
    has_codec_config: bool,
    first_received_us: u64,
    total_bytes: usize,
    chunks: BTreeMap<u16, Vec<u8>>,
}

/// Zero-queueing, memory-DoS-resistant single-slot UDP video frame reassembler.
///
/// Holds at most one in-flight frame (`active`), detects partial-frame and whole-frame gaps,
/// immediately discards broken frames without queueing, suppresses P-frames until an IDR heals
/// the stream, and rate-limits `IDR_REQUEST` signals via `IdrRateLimiter`.
pub struct UdpVideoReassembler {
    active: Option<ActiveFrame>,
    last_completed_frame_id: Option<u32>,
    highest_seen_frame_id: Option<u32>,
    needs_idr: bool,
    frame_timeout_us: u64,
    idr_limiter: IdrRateLimiter,
    stats: ReassemblerStats,
}

impl Default for UdpVideoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpVideoReassembler {
    /// Creates a reassembler with default 50 ms frame timeout and 150 ms IDR rate limit.
    pub fn new() -> Self {
        Self::with_config(DEFAULT_FRAME_TIMEOUT_US, DEFAULT_IDR_MIN_INTERVAL_US, false)
    }

    /// Creates a reassembler with explicit timeout, IDR interval, and initial keyframe policy.
    pub fn with_config(
        frame_timeout_us: u64,
        idr_min_interval_us: u64,
        require_initial_keyframe: bool,
    ) -> Self {
        Self {
            active: None,
            last_completed_frame_id: None,
            highest_seen_frame_id: None,
            needs_idr: require_initial_keyframe,
            frame_timeout_us,
            idr_limiter: IdrRateLimiter::new(idr_min_interval_us),
            stats: ReassemblerStats::default(),
        }
    }

    #[inline]
    pub fn needs_idr(&self) -> bool {
        self.needs_idr
    }

    /// Manually sets `needs_idr` (for example on decoder reset or unfreeze).
    #[inline]
    pub fn set_needs_idr(&mut self, value: bool) {
        self.needs_idr = value;
    }

    #[inline]
    pub fn stats(&self) -> ReassemblerStats {
        self.stats
    }

    /// Resets reassembly state while keeping configured timeout and rate-limit intervals.
    pub fn reset(&mut self) {
        self.active = None;
        self.last_completed_frame_id = None;
        self.highest_seen_frame_id = None;
        self.needs_idr = false;
        self.idr_limiter.reset();
    }

    fn update_highest_seen(&mut self, frame_id: u32) {
        match self.highest_seen_frame_id {
            None => self.highest_seen_frame_id = Some(frame_id),
            Some(prev) if frame_id_cmp(frame_id, prev) == Ordering::Greater => {
                self.highest_seen_frame_id = Some(frame_id);
            }
            Some(_) => {}
        }
    }

    fn try_trigger_idr(&mut self, now_us: u64) -> bool {
        let should_send = self.idr_limiter.try_acquire(now_us);
        if should_send {
            self.stats.idr_requests_triggered += 1;
        }
        should_send
    }

    /// Feeds one validated UDP `VIDEO_FRAME` fragment at monotonic timestamp `now_us`.
    pub fn push_fragment(
        &mut self,
        flags: FrameFlags,
        payload: VideoFramePayload,
        now_us: u64,
    ) -> Result<ReassembleEvent, MediaError> {
        // Step 1: Structural validation (before mutating any state).
        if payload.frag_count == 0 {
            return Err(MediaError::ZeroFragCount);
        }
        if payload.frag_idx >= payload.frag_count {
            return Err(MediaError::FragIdxOutOfBounds {
                frag_idx: payload.frag_idx,
                frag_count: payload.frag_count,
            });
        }
        if payload.nalu_bytes.is_empty() {
            return Err(MediaError::EmptyFragment);
        }
        if payload.nalu_bytes.len() > MAX_VIDEO_FRAME {
            return Err(MediaError::FrameTooLarge {
                len: payload.nalu_bytes.len(),
                max: MAX_VIDEO_FRAME,
            });
        }

        let is_keyframe = flags.is_keyframe();
        let has_codec_config = flags.is_codec_config();

        // Step 2: Stale check relative to last_completed_frame_id.
        if let Some(last_done) = self.last_completed_frame_id {
            if frame_id_cmp(payload.frame_id, last_done) != Ordering::Greater {
                self.stats.stale_fragments += 1;
                return Ok(ReassembleEvent::IgnoredStale {
                    frame_id: payload.frame_id,
                });
            }
        }

        // Step 3: Active frame comparison (if an active incomplete frame exists).
        if let Some(active_id) = self.active.as_ref().map(|a| a.frame_id) {
            match frame_id_cmp(payload.frame_id, active_id) {
                Ordering::Less => {
                    self.stats.stale_fragments += 1;
                    return Ok(ReassembleEvent::IgnoredStale {
                        frame_id: payload.frame_id,
                    });
                }
                Ordering::Equal => {
                    let active = self.active.as_mut().expect("active checked Some");
                    if payload.frag_count != active.frag_count
                        || payload.capture_pts_us != active.capture_pts_us
                        || payload.encode_us != active.encode_us
                        || is_keyframe != active.is_keyframe
                    {
                        return Err(MediaError::InconsistentFragmentMetadata {
                            frame_id: active_id,
                        });
                    }
                    if active.chunks.contains_key(&payload.frag_idx) {
                        self.stats.duplicate_fragments += 1;
                        return Ok(ReassembleEvent::DuplicateIgnored {
                            frame_id: active_id,
                            frag_idx: payload.frag_idx,
                        });
                    }

                    let new_total = active.total_bytes.checked_add(payload.nalu_bytes.len());
                    let Some(total) = new_total.filter(|&t| t <= MAX_VIDEO_FRAME) else {
                        let attempted = active.total_bytes.saturating_add(payload.nalu_bytes.len());
                        self.active = None;
                        self.needs_idr = true;
                        self.stats.frames_dropped += 1;
                        return Err(MediaError::FrameTooLarge {
                            len: attempted,
                            max: MAX_VIDEO_FRAME,
                        });
                    };

                    active.chunks.insert(payload.frag_idx, payload.nalu_bytes);
                    active.total_bytes = total;
                    active.has_codec_config |= has_codec_config;

                    if active.chunks.len() == usize::from(active.frag_count) {
                        let completed = self.active.take().expect("active checked Some");
                        let mut data = Vec::with_capacity(completed.total_bytes);
                        for chunk in completed.chunks.into_values() {
                            data.extend_from_slice(&chunk);
                        }
                        self.last_completed_frame_id = Some(completed.frame_id);
                        self.update_highest_seen(completed.frame_id);
                        self.needs_idr = false;
                        self.stats.frames_completed += 1;
                        return Ok(ReassembleEvent::FrameComplete(ReassembledFrame {
                            frame_id: completed.frame_id,
                            capture_pts_us: completed.capture_pts_us,
                            encode_us: completed.encode_us,
                            is_keyframe: completed.is_keyframe,
                            has_codec_config: completed.has_codec_config,
                            data,
                        }));
                    }

                    return Ok(ReassembleEvent::FragmentBuffered {
                        frame_id: active_id,
                        received: active.chunks.len() as u16,
                        frag_count: active.frag_count,
                    });
                }
                Ordering::Greater => {
                    // Active incomplete frame is superseded by a newer frame_id.
                    self.active = None;
                    self.stats.frames_dropped += 1;
                    self.update_highest_seen(payload.frame_id);

                    if !is_keyframe {
                        self.needs_idr = true;
                        self.stats.suppressed_non_keyframes += 1;
                        let should_send_idr = self.try_trigger_idr(now_us);
                        return Ok(ReassembleEvent::FrameDroppedNeedIdr {
                            dropped_frame_id: active_id,
                            last_good_frame_id: self.last_completed_frame_id.unwrap_or(0),
                            reason: DropReason::IncompleteSuperseded {
                                newer_frame_id: payload.frame_id,
                            },
                            should_send_idr,
                        });
                    }
                    // Incoming frame IS a keyframe: keep `needs_idr = true` until it completes,
                    // then fall through to Step 6 to start/complete the keyframe.
                    self.needs_idr = true;
                }
            }
        } else {
            // Step 4: Stale check against highest_seen_frame_id (when active is None).
            // Any frame_id <= highest_seen_frame_id has already been completed, superseded,
            // timed out, rejected as oversized, or suppressed, so reject late fragments as stale.
            if let Some(seen) = self.highest_seen_frame_id {
                if frame_id_cmp(payload.frame_id, seen) != Ordering::Greater {
                    self.stats.stale_fragments += 1;
                    return Ok(ReassembleEvent::IgnoredStale {
                        frame_id: payload.frame_id,
                    });
                }
            }

            // Step 5: Awaiting-IDR & whole-frame-gap checks (when active is None).
            self.update_highest_seen(payload.frame_id);

            if self.needs_idr && !is_keyframe {
                self.stats.suppressed_non_keyframes += 1;
                let should_send_idr = self.try_trigger_idr(now_us);
                return Ok(ReassembleEvent::SuppressedAwaitingIdr {
                    frame_id: payload.frame_id,
                    last_good_frame_id: self.last_completed_frame_id.unwrap_or(0),
                    should_send_idr,
                });
            }

            if !self.needs_idr && !is_keyframe {
                if let Some(last_done) = self.last_completed_frame_id {
                    let expected = last_done.wrapping_add(1);
                    if payload.frame_id != expected {
                        self.needs_idr = true;
                        self.stats.frames_dropped += 1;
                        self.stats.suppressed_non_keyframes += 1;
                        let should_send_idr = self.try_trigger_idr(now_us);
                        return Ok(ReassembleEvent::FrameDroppedNeedIdr {
                            dropped_frame_id: expected,
                            last_good_frame_id: last_done,
                            reason: DropReason::FrameGap {
                                expected_frame_id: expected,
                                received_frame_id: payload.frame_id,
                            },
                            should_send_idr,
                        });
                    }
                }
            }
        }

        // Step 6: Start (or immediately complete) new active frame.
        if payload.frag_count == 1 {
            self.last_completed_frame_id = Some(payload.frame_id);
            self.needs_idr = false;
            self.stats.frames_completed += 1;
            Ok(ReassembleEvent::FrameComplete(ReassembledFrame {
                frame_id: payload.frame_id,
                capture_pts_us: payload.capture_pts_us,
                encode_us: payload.encode_us,
                is_keyframe,
                has_codec_config,
                data: payload.nalu_bytes,
            }))
        } else {
            let total_bytes = payload.nalu_bytes.len();
            let frame_id = payload.frame_id;
            let frag_count = payload.frag_count;
            let mut chunks = BTreeMap::new();
            chunks.insert(payload.frag_idx, payload.nalu_bytes);
            self.active = Some(ActiveFrame {
                frame_id,
                frag_count,
                capture_pts_us: payload.capture_pts_us,
                encode_us: payload.encode_us,
                is_keyframe,
                has_codec_config,
                first_received_us: now_us,
                total_bytes,
                chunks,
            });
            Ok(ReassembleEvent::FragmentBuffered {
                frame_id,
                received: 1,
                frag_count,
            })
        }
    }

    /// Checks whether the currently buffered incomplete frame has timed out at `now_us`.
    pub fn check_timeout(&mut self, now_us: u64) -> Option<ReassembleEvent> {
        let active = self.active.as_ref()?;
        if now_us.saturating_sub(active.first_received_us) >= self.frame_timeout_us {
            let dropped_id = active.frame_id;
            self.active = None;
            self.needs_idr = true;
            self.stats.frames_dropped += 1;
            self.stats.frames_timed_out += 1;
            let should_send_idr = self.try_trigger_idr(now_us);
            Some(ReassembleEvent::FrameDroppedNeedIdr {
                dropped_frame_id: dropped_id,
                last_good_frame_id: self.last_completed_frame_id.unwrap_or(0),
                reason: DropReason::Timeout,
                should_send_idr,
            })
        } else {
            None
        }
    }
}
