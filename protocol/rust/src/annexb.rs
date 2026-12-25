use crate::header::MAX_VIDEO_FRAME;
use crate::messages::VideoCodec;
use crate::udp_media::MediaError;

/// Canonical 4-byte Annex-B start code prefix (`00 00 00 01`).
pub const ANNEXB_START_CODE_4: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
/// 3-byte Annex-B start code prefix (`00 00 01`).
pub const ANNEXB_START_CODE_3: [u8; 3] = [0x00, 0x00, 0x01];

/// A single NALU slice parsed from an Annex-B byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnexBNalu<'a> {
    /// Byte offset where the matched 3- or 4-byte start code begins.
    pub start_code_offset: usize,
    /// Length of the matched start code (always 3 or 4).
    pub start_code_len: usize,
    /// Raw NALU payload bytes (excluding start code and trailing `0x000000` padding).
    pub payload: &'a [u8],
}

/// Codec-normalized NALU semantic category for H.264 and HEVC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaluKind {
    Vps,
    Sps,
    Pps,
    IdrSlice,
    CraSlice,
    NonIdrSlice,
    Sei,
    Aud,
    Other(u8),
}

impl NaluKind {
    #[inline]
    pub const fn is_codec_config(self) -> bool {
        matches!(self, Self::Vps | Self::Sps | Self::Pps)
    }

    #[inline]
    pub const fn is_keyframe(self) -> bool {
        matches!(self, Self::IdrSlice | Self::CraSlice)
    }
}

/// Zero-panic ITU-T H.264 / H.265 Annex B.2 byte-stream parser.
///
/// Handles 3-byte and 4-byte start codes, arbitrary leading/intermediate/trailing zero padding,
/// emulation prevention (`00 00 03`), back-to-back start codes, and malformed/empty slices in
/// strict O(N) time without panicking.
pub fn parse_annexb(data: &[u8]) -> Vec<AnnexBNalu<'_>> {
    let mut nalus = Vec::new();
    let len = data.len();
    let mut cursor = 0usize;

    while cursor + 2 < len {
        // Find earliest 3-byte sequence [0x00, 0x00, 0x01] at p >= cursor.
        let mut found = None;
        let mut p = cursor;
        while p + 2 < len {
            if data[p] == 0x00 && data[p + 1] == 0x00 && data[p + 2] == 0x01 {
                found = Some(p);
                break;
            }
            p += 1;
        }

        let Some(p) = found else {
            break;
        };

        let (start_code_offset, start_code_len) = if p > cursor && data[p - 1] == 0x00 {
            (p - 1, 4)
        } else {
            (p, 3)
        };

        let payload_start = p + 3;
        let mut q = payload_start;
        while q + 2 < len {
            if data[q] == 0x00 && data[q + 1] == 0x00 && (data[q + 2] == 0x00 || data[q + 2] == 0x01)
            {
                break;
            }
            q += 1;
        }
        if q + 2 >= len {
            q = len;
        }

        if q > payload_start {
            nalus.push(AnnexBNalu {
                start_code_offset,
                start_code_len,
                payload: &data[payload_start..q],
            });
        }

        cursor = q;
    }

    nalus
}

/// Classifies a raw NALU payload (without start code) according to `codec`.
pub fn classify_nalu(codec: VideoCodec, payload: &[u8]) -> Result<NaluKind, MediaError> {
    match codec {
        VideoCodec::H264 => {
            let Some(&first) = payload.first() else {
                return Err(MediaError::MalformedNaluHeader);
            };
            if (first & 0x80) != 0 {
                return Err(MediaError::MalformedNaluHeader);
            }
            let nal_type = first & 0x1F;
            Ok(match nal_type {
                7 => NaluKind::Sps,
                8 => NaluKind::Pps,
                5 => NaluKind::IdrSlice,
                1 => NaluKind::NonIdrSlice,
                6 => NaluKind::Sei,
                9 => NaluKind::Aud,
                other => NaluKind::Other(other),
            })
        }
        VideoCodec::Hevc => {
            if payload.len() < 2 {
                return Err(MediaError::MalformedNaluHeader);
            }
            let first = payload[0];
            if (first & 0x80) != 0 {
                return Err(MediaError::MalformedNaluHeader);
            }
            let nal_type = (first >> 1) & 0x3F;
            Ok(match nal_type {
                32 => NaluKind::Vps,
                33 => NaluKind::Sps,
                34 => NaluKind::Pps,
                19 | 20 => NaluKind::IdrSlice,
                21 => NaluKind::CraSlice,
                0 | 1 => NaluKind::NonIdrSlice,
                39 | 40 => NaluKind::Sei,
                35 => NaluKind::Aud,
                other => NaluKind::Other(other),
            })
        }
    }
}

/// Extracts raw H.264 (`0..=31`) or HEVC (`0..=63`) numeric `nal_unit_type` from a NALU payload.
pub fn nalu_type_code(codec: VideoCodec, payload: &[u8]) -> Result<u8, MediaError> {
    match codec {
        VideoCodec::H264 => {
            let Some(&first) = payload.first() else {
                return Err(MediaError::MalformedNaluHeader);
            };
            if (first & 0x80) != 0 {
                return Err(MediaError::MalformedNaluHeader);
            }
            Ok(first & 0x1F)
        }
        VideoCodec::Hevc => {
            if payload.len() < 2 {
                return Err(MediaError::MalformedNaluHeader);
            }
            if (payload[0] & 0x80) != 0 {
                return Err(MediaError::MalformedNaluHeader);
            }
            Ok((payload[0] >> 1) & 0x3F)
        }
    }
}

/// Extracts complete canonical 4-byte-prefixed Annex-B codec parameter sets:
/// - H.264: requires at least one SPS and one PPS; emits `SPS... + PPS...`.
/// - HEVC: requires at least one VPS, SPS, and PPS; emits `VPS... + SPS... + PPS...`.
pub fn extract_codec_config(codec: VideoCodec, annexb: &[u8]) -> Option<Vec<u8>> {
    let nalus = parse_annexb(annexb);
    let mut vps = Vec::new();
    let mut sps = Vec::new();
    let mut pps = Vec::new();

    for nalu in nalus {
        if let Ok(kind) = classify_nalu(codec, nalu.payload) {
            match kind {
                NaluKind::Vps => vps.push(nalu.payload),
                NaluKind::Sps => sps.push(nalu.payload),
                NaluKind::Pps => pps.push(nalu.payload),
                _ => {}
            }
        }
    }

    match codec {
        VideoCodec::H264 => {
            if sps.is_empty() || pps.is_empty() {
                return None;
            }
            let total: usize = sps.iter().chain(pps.iter()).map(|p| 4 + p.len()).sum();
            let mut out = Vec::with_capacity(total);
            for ps in sps.into_iter().chain(pps) {
                out.extend_from_slice(&ANNEXB_START_CODE_4);
                out.extend_from_slice(ps);
            }
            Some(out)
        }
        VideoCodec::Hevc => {
            if vps.is_empty() || sps.is_empty() || pps.is_empty() {
                return None;
            }
            let total: usize = vps
                .iter()
                .chain(sps.iter())
                .chain(pps.iter())
                .map(|p| 4 + p.len())
                .sum();
            let mut out = Vec::with_capacity(total);
            for ps in vps.into_iter().chain(sps).chain(pps) {
                out.extend_from_slice(&ANNEXB_START_CODE_4);
                out.extend_from_slice(ps);
            }
            Some(out)
        }
    }
}

/// Returns `true` iff any NALU in `annexb` is a keyframe (`IdrSlice` or HEVC `CraSlice`).
pub fn contains_keyframe(codec: VideoCodec, annexb: &[u8]) -> bool {
    parse_annexb(annexb).into_iter().any(|nalu| {
        classify_nalu(codec, nalu.payload)
            .map(NaluKind::is_keyframe)
            .unwrap_or(false)
    })
}

/// Returns `true` iff `annexb` contains a complete parameter set (`SPS+PPS` or `VPS+SPS+PPS`).
pub fn contains_codec_config(codec: VideoCodec, annexb: &[u8]) -> bool {
    extract_codec_config(codec, annexb).is_some()
}

/// Prepends `codec_config_annexb` to `frame_annexb` only if `codec_config_annexb` is non-empty
/// and `frame_annexb` does not already contain a complete parameter set.
pub fn prepend_codec_config_if_missing(
    codec: VideoCodec,
    frame_annexb: &[u8],
    codec_config_annexb: &[u8],
) -> Vec<u8> {
    if codec_config_annexb.is_empty() || contains_codec_config(codec, frame_annexb) {
        return frame_annexb.to_vec();
    }
    let mut out = Vec::with_capacity(codec_config_annexb.len() + frame_annexb.len());
    out.extend_from_slice(codec_config_annexb);
    out.extend_from_slice(frame_annexb);
    out
}

/// Re-emits all parsed NALUs in `annexb` with canonical 4-byte `00 00 00 01` start codes.
pub fn normalize_annexb_start_codes(annexb: &[u8]) -> Vec<u8> {
    let nalus = parse_annexb(annexb);
    let total: usize = nalus.iter().map(|n| 4 + n.payload.len()).sum();
    let mut out = Vec::with_capacity(total);
    for nalu in nalus {
        out.extend_from_slice(&ANNEXB_START_CODE_4);
        out.extend_from_slice(nalu.payload);
    }
    out
}

/// Encodes raw parameter-set slices (e.g., from VideoToolbox `CMVideoFormatDescription`)
/// into canonical 4-byte-prefixed Annex-B format.
pub fn encode_param_sets_annexb(param_sets: &[&[u8]]) -> Result<Vec<u8>, MediaError> {
    if param_sets.is_empty() {
        return Err(MediaError::EmptyParameterSet);
    }
    let mut total = 0usize;
    for ps in param_sets {
        if ps.is_empty() {
            return Err(MediaError::EmptyParameterSet);
        }
        let next = total
            .checked_add(4)
            .and_then(|v| v.checked_add(ps.len()))
            .ok_or(MediaError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_VIDEO_FRAME,
            })?;
        if next > MAX_VIDEO_FRAME {
            return Err(MediaError::FrameTooLarge {
                len: next,
                max: MAX_VIDEO_FRAME,
            });
        }
        total = next;
    }

    let mut out = Vec::with_capacity(total);
    for ps in param_sets {
        out.extend_from_slice(&ANNEXB_START_CODE_4);
        out.extend_from_slice(ps);
    }
    Ok(out)
}

/// Converts a length-prefixed AVCC/HVCC access unit (e.g., macOS VideoToolbox output)
/// into canonical 4-byte Annex-B, optionally prepending raw parameter sets (`SPS/PPS` or `VPS/SPS/PPS`).
pub fn avcc_to_annexb(
    avcc: &[u8],
    length_size: usize,
    param_sets: &[&[u8]],
) -> Result<Vec<u8>, MediaError> {
    if !matches!(length_size, 1 | 2 | 4) {
        return Err(MediaError::InvalidAvccLengthSize(length_size));
    }
    if avcc.is_empty() {
        return Err(MediaError::EmptyVideoFrame);
    }
    for ps in param_sets {
        if ps.is_empty() {
            return Err(MediaError::EmptyParameterSet);
        }
    }

    let mut out = Vec::with_capacity(avcc.len().min(MAX_VIDEO_FRAME));

    for ps in param_sets {
        let next_len = out
            .len()
            .checked_add(4)
            .and_then(|v| v.checked_add(ps.len()));
        match next_len {
            Some(n) if n <= MAX_VIDEO_FRAME => {}
            _ => {
                return Err(MediaError::FrameTooLarge {
                    len: next_len.unwrap_or(usize::MAX),
                    max: MAX_VIDEO_FRAME,
                });
            }
        }
        out.extend_from_slice(&ANNEXB_START_CODE_4);
        out.extend_from_slice(ps);
    }

    let mut offset = 0usize;
    while offset < avcc.len() {
        let remaining = avcc.len() - offset;
        if remaining < length_size {
            return Err(MediaError::TruncatedAvccLength {
                offset,
                remaining,
                expected: length_size,
            });
        }

        let nalu_len = match length_size {
            1 => usize::from(avcc[offset]),
            2 => usize::from(u16::from_be_bytes([avcc[offset], avcc[offset + 1]])),
            4 => {
                let raw = u32::from_be_bytes([
                    avcc[offset],
                    avcc[offset + 1],
                    avcc[offset + 2],
                    avcc[offset + 3],
                ]);
                usize::try_from(raw).map_err(|_| MediaError::TruncatedAvccNalu {
                    offset: offset + 4,
                    declared: usize::MAX,
                    remaining: avcc.len() - (offset + 4),
                })?
            }
            _ => unreachable!("length_size validated above"),
        };
        offset += length_size;

        if nalu_len == 0 {
            return Err(MediaError::ZeroLengthAvccNalu { offset });
        }

        let data_remaining = avcc.len() - offset;
        if nalu_len > data_remaining {
            return Err(MediaError::TruncatedAvccNalu {
                offset,
                declared: nalu_len,
                remaining: data_remaining,
            });
        }

        let next_out_len = out
            .len()
            .checked_add(4)
            .and_then(|v| v.checked_add(nalu_len));
        match next_out_len {
            Some(n) if n <= MAX_VIDEO_FRAME => {}
            _ => {
                return Err(MediaError::FrameTooLarge {
                    len: next_out_len.unwrap_or(usize::MAX),
                    max: MAX_VIDEO_FRAME,
                });
            }
        }

        out.extend_from_slice(&ANNEXB_START_CODE_4);
        out.extend_from_slice(&avcc[offset..offset + nalu_len]);
        offset += nalu_len;
    }

    Ok(out)
}

/// Convenience wrapper for standard 4-byte big-endian AVCC/HVCC samples (VideoToolbox default).
pub fn avcc4_to_annexb(avcc: &[u8], param_sets: &[&[u8]]) -> Result<Vec<u8>, MediaError> {
    avcc_to_annexb(avcc, 4, param_sets)
}
