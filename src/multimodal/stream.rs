//! Specialized Multimodal Media Streams (Audio PCM16 + Video/Screen Frame Tracks)
//! with Zero-Dependency Pure-Rust DSP, Audio Delta+DTX Compression, Playable WAV Synthesis,
//! Video/Screen 64-bit Perceptual dHash + XOR Keyframe-Delta Compression, and O(log N) Millisecond Slicing.

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::codec::varint;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};

/// Encoding strategy stored per chunk in the BLAKE3 content-addressed chunk store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChunkEncoding {
    /// Generic LZ4-compressed binary payload (e.g. Opus/AAC/H.264/PNG/WebP/LiDAR).
    RawLz4 = 0,
    /// Lossless PCM16 Delta-ZigZag + Byte-Plane + LZ4 with 20ms Silence-DTX collapsing.
    Pcm16DeltaDtx = 1,
    /// Decodes to zeros with no stored payload. Lossless for digital silence only.
    SilenceDtx = 2,
    /// Video/screen pixel frame XOR'd against `keyframe_hash` then LZ4-compressed (lossless!).
    FrameXorDelta = 3,
}

impl ChunkEncoding {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChunkEncoding::RawLz4 => "RAW_LZ4",
            ChunkEncoding::Pcm16DeltaDtx => "PCM16_DELTA_DTX",
            ChunkEncoding::SilenceDtx => "SILENCE_DTX",
            ChunkEncoding::FrameXorDelta => "FRAME_XOR_DELTA",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "PCM16_DELTA_DTX" | "PCM16" => ChunkEncoding::Pcm16DeltaDtx,
            "SILENCE_DTX" | "SILENCE" => ChunkEncoding::SilenceDtx,
            "FRAME_XOR_DELTA" | "XOR_DELTA" => ChunkEncoding::FrameXorDelta,
            _ => ChunkEncoding::RawLz4,
        }
    }
}

/// Real-time pure-Rust acoustic analysis computed directly from raw PCM16 little-endian audio.
#[derive(Debug, Clone, PartialEq)]
pub struct PcmAnalysis {
    pub sample_count: usize,
    pub duration_ms: u64,
    pub rms_dbfs: f64,
    pub peak_dbfs: f64,
    pub clipping_samples: u64,
    pub zero_crossing_rate: f64,
    pub estimated_snr_db: f64,
    pub speech_ratio: f64,
    pub is_silence: bool,
    pub longest_silence_ms: u64,
    /// Detected voiced intervals `(start_ms, end_ms)` relative to chunk start.
    pub speech_segments_ms: Vec<(u64, u64)>,
}

/// Analyze raw signed 16-bit little-endian PCM audio in pure Rust (zero dependencies).
/// Extracts RMS dBFS, peak dBFS, clipping count, ZCR, adaptive SNR dB, and 20ms energy VAD segments.
pub fn analyze_pcm16(pcm_le: &[u8], sample_rate_hz: u32, channels: u16) -> PcmAnalysis {
    analyze_pcm16_with_peak(pcm_le, sample_rate_hz, channels).0
}

/// Return the exact peak magnitude alongside the VAD metrics so storage need not rescan the PCM.
pub(crate) fn analyze_pcm16_with_peak(
    pcm_le: &[u8],
    sample_rate_hz: u32,
    channels: u16,
) -> (PcmAnalysis, i32) {
    let sr = sample_rate_hz.max(1) as usize;
    let ch = channels.max(1) as usize;
    let total_samples = pcm_le.len() / 2;
    let total_frames = total_samples / ch;
    let duration_ms = ((total_frames as u64) * 1000) / (sr as u64);

    if total_samples == 0 {
        let analysis = PcmAnalysis {
            sample_count: 0,
            duration_ms: 0,
            rms_dbfs: -96.0,
            peak_dbfs: -96.0,
            clipping_samples: 0,
            zero_crossing_rate: 0.0,
            estimated_snr_db: 0.0,
            speech_ratio: 0.0,
            is_silence: true,
            longest_silence_ms: 0,
            speech_segments_ms: Vec::new(),
        };
        return (analysis, 0);
    }

    let mut sum_sq = 0.0f64;
    let mut peak = 0i32;
    let mut clipping = 0u64;
    let mut zero_crossings = 0u64;
    let mut prev_sign = 0i8;

    let mut samples = Vec::with_capacity(total_samples);
    for pair in pcm_le.as_chunks::<2>().0 {
        let s = i16::from_le_bytes([pair[0], pair[1]]);
        samples.push(s);
        let a = (s as i32).abs();
        if a > peak {
            peak = a;
        }
        if a >= 32760 {
            clipping += 1;
        }
        let f = (s as f64) / 32768.0;
        sum_sq += f * f;
        let sign = if s > 0 {
            1
        } else if s < 0 {
            -1
        } else {
            0
        };
        if sign != 0 && prev_sign != 0 && sign != prev_sign {
            zero_crossings += 1;
        }
        if sign != 0 {
            prev_sign = sign;
        }
    }

    let rms = (sum_sq / (total_samples as f64)).sqrt();
    let rms_dbfs = if rms > 1e-6 {
        (20.0 * rms.log10()).max(-96.0)
    } else {
        -96.0
    };
    let peak_norm = (peak as f64) / 32768.0;
    let peak_dbfs = if peak_norm > 1e-6 {
        (20.0 * peak_norm.log10()).max(-96.0)
    } else {
        -96.0
    };
    let zcr = (zero_crossings as f64) / (total_samples as f64);

    // 20ms frame energy VAD & adaptive SNR estimation (10th percentile frame = noise floor, 90th = speech)
    let frame_samples = ((sr * 20) / 1000).max(1) * ch;
    let mut frame_dbs = Vec::new();
    let mut voiced_flags = Vec::new();
    const SILENCE_DBFS: f64 = -45.0;

    for chunk in samples.chunks(frame_samples) {
        let mut fsq = 0.0f64;
        for &s in chunk {
            let v = (s as f64) / 32768.0;
            fsq += v * v;
        }
        let frms = (fsq / (chunk.len().max(1) as f64)).sqrt();
        let fdb = if frms > 1e-6 {
            (20.0 * frms.log10()).max(-96.0)
        } else {
            -96.0
        };
        frame_dbs.push(fdb);
        voiced_flags.push(fdb > SILENCE_DBFS);
    }

    let voiced_frames = voiced_flags.iter().filter(|&&v| v).count();
    let speech_ratio = if voiced_flags.is_empty() {
        0.0
    } else {
        (voiced_frames as f64) / (voiced_flags.len() as f64)
    };

    // Merge contiguous voiced intervals and measure longest silence gap
    let mut speech_segments_ms = Vec::new();
    let mut in_speech = false;
    let mut seg_start = 0usize;
    let mut cur_silence_frames = 0usize;
    let mut max_silence_frames = 0usize;

    for (i, &v) in voiced_flags.iter().enumerate() {
        if v {
            if !in_speech {
                in_speech = true;
                seg_start = i;
            }
            if cur_silence_frames > max_silence_frames {
                max_silence_frames = cur_silence_frames;
            }
            cur_silence_frames = 0;
        } else {
            if in_speech {
                in_speech = false;
                speech_segments_ms.push(((seg_start as u64) * 20, (i as u64) * 20));
            }
            cur_silence_frames += 1;
        }
    }
    if in_speech {
        speech_segments_ms.push(((seg_start as u64) * 20, (voiced_flags.len() as u64) * 20));
    }
    if cur_silence_frames > max_silence_frames {
        max_silence_frames = cur_silence_frames;
    }

    let mut sorted_dbs = frame_dbs.clone();
    sorted_dbs.sort_by(|a, b| a.total_cmp(b));
    let estimated_snr_db = if sorted_dbs.len() >= 2 {
        let p10 = sorted_dbs[(sorted_dbs.len() - 1) / 10];
        let p90 = sorted_dbs[((sorted_dbs.len() - 1) * 9) / 10];
        (p90 - p10).max(0.0)
    } else {
        0.0
    };

    let analysis = PcmAnalysis {
        sample_count: total_samples,
        duration_ms,
        rms_dbfs,
        peak_dbfs,
        clipping_samples: clipping,
        zero_crossing_rate: zcr,
        estimated_snr_db,
        speech_ratio,
        is_silence: voiced_frames == 0 && peak_dbfs <= SILENCE_DBFS,
        longest_silence_ms: (max_silence_frames as u64) * 20,
        speech_segments_ms,
    };
    (analysis, peak)
}

/// Pure-Rust PCM16 Voice Audio Codec (`PCM16_DELTA_DTX`):
/// 1. Collapses 20ms frames whose peak magnitude is at most `silence_amp_threshold` into
///    runs of zeros (DTX). Media tracks use `0` for bit-exact reconstruction. Positive
///    thresholds are lossy. Negative thresholds disable DTX.
/// 2. Other frames are delta-encoded (`d[i] = x[i] - x[i-1]`), ZigZag mapped to `u16`,
///    byte-plane separated (high bytes together, low bytes together), and LZ4 compressed.
///
/// Format: `[magic: b"TPD1"][sample_count: u32 LE][raw_stream_len: u32 LE][lz4_compressed_stream]`
pub fn encode_pcm16_delta_dtx(
    pcm_le: &[u8],
    sample_rate_hz: u32,
    channels: u16,
    silence_amp_threshold: i16,
) -> Vec<u8> {
    let total_samples = pcm_le.len() / 2;
    let sr = sample_rate_hz.max(1) as usize;
    let ch = channels.max(1) as usize;
    let frame_samples = ((sr * 20) / 1000).max(1) * ch;

    // Build compact frame-typed payload before LZ4
    // Frame header byte:
    //   0x00 + varint(silent_samples) -> DTX silence run of `silent_samples` zeros
    //   0x01 + varint(n_samples) + hi_bytes[n] + lo_bytes[n] -> active delta-zigzag speech frame
    let mut raw_stream = Vec::with_capacity(pcm_le.len() + 32);
    let mut idx = 0usize;
    let mut pending_silence = 0usize;

    while idx < total_samples {
        let end = (idx + frame_samples).min(total_samples);
        let n = end - idx;
        let mut max_abs = 0i32;
        for i in idx..end {
            let s = i16::from_le_bytes([pcm_le[i * 2], pcm_le[i * 2 + 1]]);
            let a = (s as i32).abs();
            if a > max_abs {
                max_abs = a;
            }
        }
        if silence_amp_threshold >= 0 && max_abs <= (silence_amp_threshold as i32) {
            pending_silence += n;
        } else {
            if pending_silence > 0 {
                raw_stream.push(0x00);
                varint::encode_u64(pending_silence as u64, &mut raw_stream);
                pending_silence = 0;
            }
            raw_stream.push(0x01);
            varint::encode_u64(n as u64, &mut raw_stream);
            let mut hi = Vec::with_capacity(n);
            let mut lo = Vec::with_capacity(n);
            let mut prev = 0i16;
            for i in idx..end {
                let s = i16::from_le_bytes([pcm_le[i * 2], pcm_le[i * 2 + 1]]);
                let d = s.wrapping_sub(prev);
                prev = s;
                let zz = ((d << 1) ^ (d >> 15)) as u16;
                hi.push((zz >> 8) as u8);
                lo.push((zz & 0xff) as u8);
            }
            raw_stream.extend_from_slice(&hi);
            raw_stream.extend_from_slice(&lo);
        }
        idx = end;
    }
    if pending_silence > 0 {
        raw_stream.push(0x00);
        varint::encode_u64(pending_silence as u64, &mut raw_stream);
    }

    let compressed = lz4::compress(&raw_stream);
    let mut out = Vec::with_capacity(12 + compressed.len());
    out.extend_from_slice(b"TPD1");
    out.extend_from_slice(&(total_samples as u32).to_le_bytes());
    out.extend_from_slice(&(raw_stream.len() as u32).to_le_bytes());
    out.extend_from_slice(&compressed);
    out
}

/// Decode `PCM16_DELTA_DTX` back to signed 16-bit little-endian PCM bytes.
pub fn decode_pcm16_delta_dtx(encoded: &[u8]) -> Result<Vec<u8>> {
    if encoded.len() < 12 || &encoded[0..4] != b"TPD1" {
        return Err(DbError::Codec("invalid TPD1 PCM16_DELTA_DTX header".into()));
    }
    let total_samples = u32::from_le_bytes(encoded[4..8].try_into().unwrap()) as usize;
    let _raw_len = u32::from_le_bytes(encoded[8..12].try_into().unwrap()) as usize;
    let raw_stream = lz4::decompress(&encoded[12..])?;

    let mut out = Vec::with_capacity(total_samples * 2);
    let mut pos = 0usize;
    while pos < raw_stream.len() {
        let tag = raw_stream[pos];
        pos += 1;
        let n = varint::decode_u64(&raw_stream, &mut pos)? as usize;
        match tag {
            0x00 => {
                out.resize(out.len() + n * 2, 0u8);
            }
            0x01 => {
                if pos + n * 2 > raw_stream.len() {
                    return Err(DbError::Codec("truncated TPD1 active speech frame".into()));
                }
                let hi = &raw_stream[pos..pos + n];
                let lo = &raw_stream[pos + n..pos + 2 * n];
                pos += 2 * n;
                let mut prev = 0i16;
                for i in 0..n {
                    let zz = ((hi[i] as u16) << 8) | (lo[i] as u16);
                    let d = ((zz >> 1) as i16) ^ (-((zz & 1) as i16));
                    let s = prev.wrapping_add(d);
                    prev = s;
                    out.extend_from_slice(&s.to_le_bytes());
                }
            }
            other => {
                return Err(DbError::Codec(format!("unknown TPD1 frame tag {other}")));
            }
        }
    }
    Ok(out)
}

/// Decode a single ITU-T G.711 mu-law byte into signed 16-bit linear PCM.
#[inline]
pub fn decode_mulaw_sample(u: u8) -> i16 {
    let u = !u;
    let sign = (u & 0x80) != 0;
    let exponent = ((u >> 4) & 0x07) as u32;
    let mantissa = (u & 0x0F) as i32;
    let sample = (((mantissa << 3) + 0x84) << exponent) - 0x84;
    if sign {
        (-sample) as i16
    } else {
        sample as i16
    }
}

/// Decode a buffer of ITU-T G.711 mu-law bytes (1 byte/sample) into signed 16-bit LE PCM.
pub fn decode_mulaw_to_pcm16(mulaw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mulaw.len().saturating_mul(2));
    for &b in mulaw {
        out.extend_from_slice(&decode_mulaw_sample(b).to_le_bytes());
    }
    out
}

/// Decode a single ITU-T G.711 A-law byte into signed 16-bit linear PCM.
#[inline]
pub fn decode_alaw_sample(a: u8) -> i16 {
    let a = a ^ 0x55;
    let sign = (a & 0x80) != 0;
    let exponent = ((a >> 4) & 0x07) as u32;
    let mantissa = (a & 0x0F) as i32;
    let sample = if exponent == 0 {
        (mantissa << 4) + 8
    } else {
        ((mantissa << 4) + 0x108) << (exponent - 1)
    };
    if sign {
        sample as i16
    } else {
        (-sample) as i16
    }
}

/// Decode a buffer of ITU-T G.711 A-law bytes (1 byte/sample) into signed 16-bit LE PCM.
pub fn decode_alaw_to_pcm16(alaw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(alaw.len().saturating_mul(2));
    for &b in alaw {
        out.extend_from_slice(&decode_alaw_sample(b).to_le_bytes());
    }
    out
}

/// Wrap raw PCM16 little-endian bytes in a standard playable 44-byte RIFF/WAVE header (`.wav`).
pub fn encode_wav_pcm16(pcm_le: &[u8], sample_rate_hz: u32, channels: u16) -> Vec<u8> {
    let ch = channels.max(1);
    let sr = sample_rate_hz.max(8000);
    let bits_per_sample: u16 = 16;
    let block_align: u16 = ch * (bits_per_sample / 8);
    let byte_rate: u32 = sr * (block_align as u32);
    let data_len = pcm_le.len() as u32;
    let riff_len = 36u32.saturating_add(data_len);

    let mut out = Vec::with_capacity(44 + pcm_le.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_len.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // PCM fmt chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM format = 1
    out.extend_from_slice(&ch.to_le_bytes());
    out.extend_from_slice(&sr.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(pcm_le);
    out
}

/// Compute a 64-bit perceptual difference hash (`dHash64`) over a raw pixel frame buffer
/// (or arbitrary binary image frame), enabling instant visual scene-change detection and
/// near-duplicate screenshot/video clustering without external vision libraries.
pub fn compute_dhash64(frame_bytes: &[u8], width: u32, height: u32) -> u64 {
    if frame_bytes.is_empty() {
        return 0;
    }
    // Downsample to a 9x8 luminance grid using fast nearest-neighbor striding
    let mut grid = [0u8; 72];
    if width >= 9 && height >= 8 && frame_bytes.len() >= (width as usize) * (height as usize) {
        let bpp = (frame_bytes.len() / ((width as usize) * (height as usize))).max(1);
        for gy in 0..8usize {
            let sy = (gy * (height as usize)) / 8;
            for gx in 0..9usize {
                let sx = (gx * (width as usize)) / 9;
                let off = (sy * (width as usize) + sx) * bpp;
                let luma = if bpp >= 3 && off + 2 < frame_bytes.len() {
                    ((frame_bytes[off] as u32 * 77
                        + frame_bytes[off + 1] as u32 * 150
                        + frame_bytes[off + 2] as u32 * 29)
                        >> 8) as u8
                } else {
                    frame_bytes[off.min(frame_bytes.len() - 1)]
                };
                grid[gy * 9 + gx] = luma;
            }
        }
    } else {
        // Fallback for compressed PNG/JPEG/WebP buffers: 72 evenly-spaced byte buckets
        let stride = (frame_bytes.len() / 72).max(1);
        for (i, slot) in grid.iter_mut().enumerate() {
            let start = (i * stride).min(frame_bytes.len() - 1);
            let end = ((i + 1) * stride).min(frame_bytes.len()).max(start + 1);
            let sum: u32 = frame_bytes[start..end].iter().map(|&b| b as u32).sum();
            *slot = (sum / (end - start) as u32) as u8;
        }
    }

    let mut hash = 0u64;
    let mut bit = 0u32;
    for gy in 0..8usize {
        for gx in 0..8usize {
            if grid[gy * 9 + gx] > grid[gy * 9 + gx + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

/// Hamming distance between two 64-bit perceptual dHashes (0 = identical scene, <= 6 = near-identical).
pub fn dhash_hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Lossless XOR delta encoding of a video/screen frame against its reference keyframe,
/// followed by LZ4 compression. When only a cursor/button/text box changed on screen,
/// `curr XOR keyframe` is 95%+ zeros and LZ4 compresses it 10x–50x!
pub fn encode_frame_xor_lz4(curr: &[u8], keyframe: &[u8]) -> Vec<u8> {
    let mut xor_buf = vec![0u8; curr.len()];
    let common = curr.len().min(keyframe.len());
    for i in 0..common {
        xor_buf[i] = curr[i] ^ keyframe[i];
    }
    if curr.len() > common {
        xor_buf[common..].copy_from_slice(&curr[common..]);
    }
    let comp = lz4::compress(&xor_buf);
    let mut out = Vec::with_capacity(8 + comp.len());
    out.extend_from_slice(b"TXD1");
    out.extend_from_slice(&(curr.len() as u32).to_le_bytes());
    out.extend_from_slice(&comp);
    out
}

/// Reconstruct the exact lossless video/screen frame from a `TXD1` XOR delta + its reference keyframe.
pub fn decode_frame_xor_lz4(encoded: &[u8], keyframe: &[u8]) -> Result<Vec<u8>> {
    if encoded.len() < 8 || &encoded[0..4] != b"TXD1" {
        return Err(DbError::Codec("invalid TXD1 frame XOR delta header".into()));
    }
    let _orig_len = u32::from_le_bytes(encoded[4..8].try_into().unwrap()) as usize;
    let mut frame = lz4::decompress(&encoded[8..])?;
    let common = frame.len().min(keyframe.len());
    for i in 0..common {
        frame[i] ^= keyframe[i];
    }
    Ok(frame)
}

/// One time-indexed chunk inside a continuous `MediaTrack` (audio stream, screen capture, webcam, LiDAR).
#[derive(Debug, Clone, PartialEq)]
pub struct MediaChunkRef {
    pub chunk_index: u32,
    pub start_ms: u64,
    pub end_ms: u64,
    pub timestamp_ns: u64,
    /// BLAKE3 hash inside `MerkleDagStore` (`Hash256::ZERO` for pure `SILENCE_DTX` chunks!).
    pub blob_hash: Hash256,
    /// Reference keyframe BLAKE3 hash when `encoding == ChunkEncoding::FrameXorDelta`.
    pub keyframe_hash: Option<Hash256>,
    pub encoding: ChunkEncoding,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub is_keyframe: bool,
    /// Voice activity classification. Quiet nonzero PCM can also set this flag.
    pub is_silence: bool,
    pub rms_dbfs: Option<f64>,
    pub speech_ratio: Option<f64>,
    pub clipping_samples: u64,
    pub dhash64: Option<u64>,
    pub transcript: String,
    pub deduplicated: bool,
    pub embedding: Option<Vec<f32>>,
}

impl MediaChunkRef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("chunk_index".into(), JsonValue::Int(self.chunk_index as i64));
        m.insert("start_ms".into(), JsonValue::Int(self.start_ms as i64));
        m.insert("end_ms".into(), JsonValue::Int(self.end_ms as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert("blob_hash".into(), JsonValue::String(self.blob_hash.to_hex()));
        if let Some(kh) = self.keyframe_hash {
            m.insert("keyframe_hash".into(), JsonValue::String(kh.to_hex()));
        }
        m.insert(
            "encoding".into(),
            JsonValue::String(self.encoding.as_str().into()),
        );
        m.insert("raw_bytes".into(), JsonValue::Int(self.raw_bytes as i64));
        m.insert("stored_bytes".into(), JsonValue::Int(self.stored_bytes as i64));
        m.insert("is_keyframe".into(), JsonValue::Bool(self.is_keyframe));
        m.insert("is_silence".into(), JsonValue::Bool(self.is_silence));
        if let Some(r) = self.rms_dbfs {
            m.insert("rms_dbfs".into(), JsonValue::Float(r));
        }
        if let Some(sr) = self.speech_ratio {
            m.insert("speech_ratio".into(), JsonValue::Float(sr));
        }
        m.insert(
            "clipping_samples".into(),
            JsonValue::Int(self.clipping_samples as i64),
        );
        if let Some(dh) = self.dhash64 {
            m.insert("dhash64".into(), JsonValue::String(format!("{dh:016x}")));
        }
        if !self.transcript.is_empty() {
            m.insert("transcript".into(), JsonValue::String(self.transcript.clone()));
        }
        m.insert("deduplicated".into(), JsonValue::Bool(self.deduplicated));
        if let Some(ref emb) = self.embedding {
            m.insert(
                "embedding".into(),
                JsonValue::Array(emb.iter().map(|&x| JsonValue::Float(x as f64)).collect()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let blob_hash = match v.get("blob_hash").and_then(|x| x.as_str()) {
            Some(h) if !h.is_empty() => Hash256::from_hex(h)?,
            _ => Hash256::ZERO,
        };
        let keyframe_hash = v
            .get("keyframe_hash")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .and_then(|h| Hash256::from_hex(h).ok());
        let dhash64 = v
            .get("dhash64")
            .and_then(|x| x.as_str())
            .and_then(|s| u64::from_str_radix(s, 16).ok());
        Ok(Self {
            chunk_index: v.get("chunk_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            start_ms: v.get("start_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            end_ms: v.get("end_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            timestamp_ns: v.get("timestamp_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            blob_hash,
            keyframe_hash,
            encoding: ChunkEncoding::from_str_loose(
                v.get("encoding")
                    .and_then(|x| x.as_str())
                    .unwrap_or("RAW_LZ4"),
            ),
            raw_bytes: v.get("raw_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
            stored_bytes: v.get("stored_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
            is_keyframe: v
                .get("is_keyframe")
                .and_then(|x| x.as_bool())
                .unwrap_or(true),
            is_silence: v
                .get("is_silence")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            rms_dbfs: v.get("rms_dbfs").and_then(|x| x.as_f64()),
            speech_ratio: v.get("speech_ratio").and_then(|x| x.as_f64()),
            clipping_samples: v
                .get("clipping_samples")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            dhash64,
            transcript: v
                .get("transcript")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            deduplicated: v
                .get("deduplicated")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            embedding: v.get("embedding").and_then(|x| x.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_f64().map(|f| f as f32))
                    .collect()
            }),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(bytes: &[u8]) -> Result<Self> {
        MEDIA_CHUNK_REF_DECODE_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-utf8 media chunk".into()))?;
        Self::from_json(&json::parse(s)?)
    }
}

static MEDIA_CHUNK_REF_DECODE_COUNT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Total calls to [`MediaChunkRef::decode_bin`] in this process.
pub fn media_chunk_ref_decode_count() -> u64 {
    MEDIA_CHUNK_REF_DECODE_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Continuous time-indexed multimodal stream (user voice audio, agent TTS audio, mixed call audio,
/// desktop screen recording, webcam stream, robot wrist/overhead camera).
#[derive(Debug, Clone, PartialEq)]
pub struct MediaTrack {
    pub track_id: String,
    pub trace_id: TraceId,
    pub session_id: String,
    pub user_id: String,
    /// e.g. `"user_audio"`, `"agent_audio"`, `"mixed_audio"`, `"screen_video"`, `"webcam"`.
    pub track_name: String,
    /// `"AUDIO"` | `"VIDEO"` | `"SCREEN"` | `"SENSOR"`
    pub modality: String,
    /// `"pcm16"` | `"opus"` | `"mulaw"` | `"rgb24"` | `"rgba32"` | `"png"` | `"h264"`
    pub codec: String,
    pub sample_rate_hz: Option<u32>,
    pub channels: Option<u16>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub fps: Option<f32>,
    pub start_ns: u64,
    pub total_duration_ms: u64,
    pub raw_bytes_total: u64,
    pub stored_bytes_total: u64,
    pub dedup_chunks: u64,
    pub silence_chunks: u64,
    pub delta_chunks: u64,
    /// Time-ordered chunk index enabling O(log N) millisecond-range seeking & slicing.
    pub chunks: Vec<MediaChunkRef>,
    /// Tracks the latest stored keyframe hash & raw length for automatic XOR delta encoding.
    pub last_keyframe_hash: Option<Hash256>,
    pub last_keyframe_dhash: Option<u64>,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl MediaTrack {
    pub fn lsm_key(&self) -> String {
        self.track_id.clone()
    }

    pub fn compression_ratio(&self) -> f64 {
        if self.stored_bytes_total == 0 {
            if self.raw_bytes_total > 0 {
                self.raw_bytes_total as f64
            } else {
                1.0
            }
        } else {
            (self.raw_bytes_total as f64) / (self.stored_bytes_total as f64)
        }
    }

    pub fn silence_ratio(&self) -> f64 {
        if self.chunks.is_empty() {
            0.0
        } else {
            (self.silence_chunks as f64) / (self.chunks.len() as f64)
        }
    }

    /// Range query returning all chunks overlapping `[start_ms, end_ms]` in
    /// `(start_ms, end_ms, chunk_index)` time order, without assuming `end_ms` is monotone
    /// or that chunks were appended in time order.
    pub fn overlapping_chunks(&self, start_ms: u64, end_ms: u64) -> Vec<&MediaChunkRef> {
        if self.chunks.is_empty() || start_ms > end_ms {
            return Vec::new();
        }
        let overlaps = |c: &MediaChunkRef| {
            c.start_ms <= end_ms
                && (c.end_ms > start_ms || (c.start_ms == start_ms && c.end_ms == start_ms))
        };
        let is_time_sorted = self.chunks.windows(2).all(|w| {
            (w[0].start_ms, w[0].end_ms, w[0].chunk_index)
                <= (w[1].start_ms, w[1].end_ms, w[1].chunk_index)
        });
        if is_time_sorted {
            let upper = self.chunks.partition_point(|c| c.start_ms <= end_ms);
            self.chunks[..upper].iter().filter(|c| overlaps(c)).collect()
        } else {
            let mut out: Vec<&MediaChunkRef> =
                self.chunks.iter().filter(|c| overlaps(c)).collect();
            out.sort_by_key(|c| (c.start_ms, c.end_ms, c.chunk_index));
            out
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("track_id".into(), JsonValue::String(self.track_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert(
            "track_name".into(),
            JsonValue::String(self.track_name.clone()),
        );
        m.insert("modality".into(), JsonValue::String(self.modality.clone()));
        m.insert("codec".into(), JsonValue::String(self.codec.clone()));
        if let Some(sr) = self.sample_rate_hz {
            m.insert("sample_rate_hz".into(), JsonValue::Int(sr as i64));
        }
        if let Some(ch) = self.channels {
            m.insert("channels".into(), JsonValue::Int(ch as i64));
        }
        if let Some(w) = self.width {
            m.insert("width".into(), JsonValue::Int(w as i64));
        }
        if let Some(h) = self.height {
            m.insert("height".into(), JsonValue::Int(h as i64));
        }
        if let Some(fps) = self.fps {
            m.insert("fps".into(), JsonValue::Float(fps as f64));
        }
        m.insert("start_ns".into(), JsonValue::Int(self.start_ns as i64));
        m.insert(
            "total_duration_ms".into(),
            JsonValue::Int(self.total_duration_ms as i64),
        );
        m.insert(
            "raw_bytes_total".into(),
            JsonValue::Int(self.raw_bytes_total as i64),
        );
        m.insert(
            "stored_bytes_total".into(),
            JsonValue::Int(self.stored_bytes_total as i64),
        );
        m.insert(
            "compression_ratio".into(),
            JsonValue::Float(self.compression_ratio()),
        );
        m.insert("dedup_chunks".into(), JsonValue::Int(self.dedup_chunks as i64));
        m.insert(
            "silence_chunks".into(),
            JsonValue::Int(self.silence_chunks as i64),
        );
        m.insert("delta_chunks".into(), JsonValue::Int(self.delta_chunks as i64));
        m.insert(
            "chunks".into(),
            JsonValue::Array(self.chunks.iter().map(|c| c.to_json()).collect()),
        );
        if let Some(kh) = self.last_keyframe_hash {
            m.insert("last_keyframe_hash".into(), JsonValue::String(kh.to_hex()));
        }
        if let Some(dh) = self.last_keyframe_dhash {
            m.insert(
                "last_keyframe_dhash".into(),
                JsonValue::String(format!("{dh:016x}")),
            );
        }
        if !self.attributes.is_empty() {
            m.insert(
                "attributes".into(),
                JsonValue::Object(self.attributes.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let now = now_unix_nanos();
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        let chunks = match v.get("chunks") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(MediaChunkRef::from_json)
                .collect::<Result<Vec<_>>>()?,
            _ => Vec::new(),
        };
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        let last_keyframe_hash = v
            .get("last_keyframe_hash")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .and_then(|h| Hash256::from_hex(h).ok());
        let last_keyframe_dhash = v
            .get("last_keyframe_dhash")
            .and_then(|x| x.as_str())
            .and_then(|s| u64::from_str_radix(s, 16).ok());

        Ok(Self {
            track_id: v
                .get("track_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("trk_{}", SpanId::new_random().to_hex())),
            trace_id,
            session_id: v
                .get("session_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            track_name: v
                .get("track_name")
                .and_then(|x| x.as_str())
                .unwrap_or("main")
                .to_string(),
            modality: v
                .get("modality")
                .and_then(|x| x.as_str())
                .unwrap_or("AUDIO")
                .to_ascii_uppercase(),
            codec: v
                .get("codec")
                .and_then(|x| x.as_str())
                .unwrap_or("pcm16")
                .to_ascii_lowercase(),
            sample_rate_hz: v
                .get("sample_rate_hz")
                .and_then(|x| x.as_u64())
                .map(|n| n as u32),
            channels: v
                .get("channels")
                .and_then(|x| x.as_u64())
                .map(|n| n as u16),
            width: v.get("width").and_then(|x| x.as_u64()).map(|n| n as u32),
            height: v.get("height").and_then(|x| x.as_u64()).map(|n| n as u32),
            fps: v.get("fps").and_then(|x| x.as_f64()).map(|f| f as f32),
            start_ns: v.get("start_ns").and_then(|x| x.as_u64()).unwrap_or(now),
            total_duration_ms: v
                .get("total_duration_ms")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            raw_bytes_total: v
                .get("raw_bytes_total")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            stored_bytes_total: v
                .get("stored_bytes_total")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            dedup_chunks: v.get("dedup_chunks").and_then(|x| x.as_u64()).unwrap_or(0),
            silence_chunks: v
                .get("silence_chunks")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            delta_chunks: v.get("delta_chunks").and_then(|x| x.as_u64()).unwrap_or(0),
            chunks,
            last_keyframe_hash,
            last_keyframe_dhash,
            attributes,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Track columns whose stored values depend on content stored by other tracks or tenants.
///
/// Chunk blobs live in one content-addressed store shared by every tenant, so a chunk whose
/// bytes another track already stored counts toward `dedup_chunks` and adds 0 to
/// `stored_bytes_total`; `compression_ratio` is derived from those two. A caller who reads them
/// for its own track learns whether someone else uploaded the same bytes. Only callers that may
/// read physical storage statistics (admins without row-level security) see these values.
pub const MEDIA_TRACK_PHYSICAL_STAT_COLUMNS: [&str; 3] =
    ["stored_bytes_total", "compression_ratio", "dedup_chunks"];

/// Replace the physical storage statistics of a track row with NULL for callers that may not
/// read them. Every other column is left unchanged.
pub fn mask_media_track_physical_stats(row: &mut BTreeMap<String, JsonValue>) {
    for col in MEDIA_TRACK_PHYSICAL_STAT_COLUMNS {
        if let Some(v) = row.get_mut(col) {
            *v = JsonValue::Null;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_media_track_physical_stats_nulls_only_shared_store_columns() {
        let mut row = BTreeMap::new();
        row.insert("track_id".to_string(), JsonValue::String("t".into()));
        row.insert("raw_bytes_total".to_string(), JsonValue::Int(100));
        row.insert("stored_bytes_total".to_string(), JsonValue::Int(0));
        row.insert("compression_ratio".to_string(), JsonValue::Float(100.0));
        row.insert("dedup_chunks".to_string(), JsonValue::Int(1));
        row.insert("delta_chunks".to_string(), JsonValue::Int(2));
        mask_media_track_physical_stats(&mut row);
        assert_eq!(row.get("stored_bytes_total"), Some(&JsonValue::Null));
        assert_eq!(row.get("compression_ratio"), Some(&JsonValue::Null));
        assert_eq!(row.get("dedup_chunks"), Some(&JsonValue::Null));
        assert_eq!(row.get("raw_bytes_total"), Some(&JsonValue::Int(100)));
        assert_eq!(row.get("delta_chunks"), Some(&JsonValue::Int(2)));
        assert_eq!(row.get("track_id"), Some(&JsonValue::String("t".into())));
        assert_eq!(row.len(), 6, "masking must not add columns");
    }

    fn synth_pcm16_sine(sample_rate_hz: u32, duration_ms: u64, freq_hz: f64, amp: f64) -> Vec<u8> {
        let n = ((sample_rate_hz as u64 * duration_ms) / 1000) as usize;
        let mut out = Vec::with_capacity(n * 2);
        for i in 0..n {
            let t = (i as f64) / (sample_rate_hz as f64);
            let s = ((2.0 * std::f64::consts::PI * freq_hz * t).sin() * amp * 32767.0)
                .clamp(-32768.0, 32767.0) as i16;
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    #[test]
    fn test_pcm16_dsp_vad_delta_dtx_codec_and_wav() {
        // 500ms silence + 500ms 440Hz speech-level tone + 500ms silence at 16kHz mono
        let mut pcm = vec![0u8; 16_000]; // 500ms silence (8000 samples * 2B)
        pcm.extend_from_slice(&synth_pcm16_sine(16_000, 500, 440.0, 0.5));
        pcm.extend_from_slice(&vec![0u8; 16_000]); // 500ms silence

        let analysis = analyze_pcm16(&pcm, 16_000, 1);
        assert_eq!(analysis.duration_ms, 1500);
        assert!(!analysis.is_silence);
        assert!(analysis.speech_ratio > 0.25 && analysis.speech_ratio < 0.45);
        assert_eq!(analysis.clipping_samples, 0);
        assert!(analysis.estimated_snr_db > 30.0);
        assert!(analysis.longest_silence_ms >= 480);
        assert_eq!(analysis.speech_segments_ms.len(), 1);

        // Lossless delta+DTX roundtrip (threshold=0 => bit-exact!)
        let enc_lossless = encode_pcm16_delta_dtx(&pcm, 16_000, 1, 0);
        assert!(
            enc_lossless.len() * 4 < pcm.len(),
            "expected >4x audio compression on voice+silence, raw={} enc={}",
            pcm.len(),
            enc_lossless.len()
        );
        let dec = decode_pcm16_delta_dtx(&enc_lossless).unwrap();
        assert_eq!(dec, pcm);

        // Valid RIFF/WAVE header check
        let wav = encode_wav_pcm16(&dec, 16_000, 1);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(wav.len(), 44 + pcm.len());
    }

    #[test]
    fn test_video_dhash_and_xor_delta_frame_compression() {
        // 64x64 RGB24 desktop frame with a gradient background
        let w = 64u32;
        let h = 64u32;
        let mut keyframe = vec![0u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in 0..w {
                let off = ((y * w + x) * 3) as usize;
                keyframe[off] = (x * 4) as u8;
                keyframe[off + 1] = (y * 4) as u8;
                keyframe[off + 2] = 128;
            }
        }
        // Frame 2 only moves a tiny 4x4 cursor block!
        let mut frame2 = keyframe.clone();
        for y in 10..14 {
            for x in 20..24 {
                let off = ((y * w + x) * 3) as usize;
                frame2[off] = 255;
                frame2[off + 1] = 255;
                frame2[off + 2] = 255;
            }
        }

        let h1 = compute_dhash64(&keyframe, w, h);
        let h2 = compute_dhash64(&frame2, w, h);
        assert!(
            dhash_hamming_distance(h1, h2) <= 4,
            "near-identical screen frames should have low dHash distance"
        );

        let delta = encode_frame_xor_lz4(&frame2, &keyframe);
        assert!(
            delta.len() * 15 < frame2.len(),
            "expected >15x lossless XOR delta compression on UI cursor update, raw={} delta={}",
            frame2.len(),
            delta.len()
        );
        let restored = decode_frame_xor_lz4(&delta, &keyframe).unwrap();
        assert_eq!(restored, frame2);
    }

    #[test]
    fn audio_wav_slice_handles_mulaw_rejects_opus_and_preserves_fractional_ms_pcm16() {
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_audio_wav_repro_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let tid = TraceId::new_random();

        let mk_audio_track = |id: &str, codec: &str, sr: u32, ch: u16| MediaTrack {
            track_id: id.into(),
            trace_id: tid,
            session_id: "s1".into(),
            user_id: "u1".into(),
            track_name: id.into(),
            modality: "AUDIO".into(),
            codec: codec.into(),
            sample_rate_hz: Some(sr),
            channels: Some(ch),
            width: None,
            height: None,
            fps: None,
            start_ns: 1_700_000_000_000_000_000,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: BTreeMap::new(),
        };

        // Positive control: whole-ms 16 kHz mono PCM16 slices cleanly.
        db.create_media_track(mk_audio_track("trk_pcm_ok", "pcm16", 16_000, 1))
            .unwrap();
        let pcm_ok: Vec<u8> = (0..1600i16)
            .flat_map(|i| (i.wrapping_mul(17)).to_le_bytes())
            .collect();
        db.append_media_chunk("trk_pcm_ok", 0, 100, &pcm_ok, None, None)
            .unwrap();
        let wav_ok = db.slice_media_track_wav("trk_pcm_ok", 0, 100).unwrap();
        assert_eq!(&wav_ok[..4], b"RIFF");
        assert_eq!(&wav_ok[44..], pcm_ok.as_slice());

        // 1. 8 kHz mu-law (1 byte per sample): 500ms silence (0xFF) + 500ms non-zero code (0x80).
        // Slicing [500, 1000) ms must return 4,000 decoded PCM16 samples (8,000 bytes + 44 header),
        // NOT empty bytes or raw mu-law bytes.
        db.create_media_track(mk_audio_track("trk_mulaw", "mulaw", 8_000, 1))
            .unwrap();
        let mut mulaw_bytes = vec![0xFFu8; 4_000];
        mulaw_bytes.extend(std::iter::repeat_n(0x80u8, 4_000));
        db.append_media_chunk("trk_mulaw", 0, 1000, &mulaw_bytes, None, None)
            .unwrap();
        let wav_mulaw = db
            .slice_media_track_wav("trk_mulaw", 500, 1000)
            .expect("8 kHz mu-law WAV slice must decode cleanly");
        assert_eq!(&wav_mulaw[..4], b"RIFF");
        assert_eq!(
            wav_mulaw.len(),
            44 + 8_000,
            "500ms of 8 kHz mono mu-law must decode to 4000 PCM16 samples (8000 bytes)"
        );
        // ITU-T G.711 mu-law 0x80 decodes to +32124 (0x7D7C), not raw 0x8080.
        let first_sample = i16::from_le_bytes([wav_mulaw[44], wav_mulaw[45]]);
        assert_eq!(first_sample, 32124);

        // 2. Opus track must refuse WAV export instead of wrapping compressed bytes in a PCM header.
        db.create_media_track(mk_audio_track("trk_opus", "opus", 48_000, 1))
            .unwrap();
        db.append_media_chunk("trk_opus", 0, 1000, b"R1R1", None, None)
            .unwrap();
        let err_opus = db.slice_media_track_wav("trk_opus", 0, 1000);
        assert!(
            matches!(err_opus, Err(DbError::InvalidArgument(_))),
            "opus WAV slice must return InvalidArgument error, got {err_opus:?}"
        );

        // 3. Fractional-ms PCM16 chunk (1,024 samples at 24 kHz = 42.666ms) with end_ms=0 must
        // preserve all 1,024 samples (2,048 bytes) on full-track WAV export.
        db.create_media_track(mk_audio_track("trk_24k_frac", "pcm16", 24_000, 1))
            .unwrap();
        let pcm_1024: Vec<u8> = (0..1024i16)
            .flat_map(|i| (i.wrapping_mul(29)).to_le_bytes())
            .collect();
        db.append_media_chunk("trk_24k_frac", 0, 0, &pcm_1024, None, None)
            .unwrap();
        let wav_frac = db.slice_media_track_wav("trk_24k_frac", 0, 1000).unwrap();
        assert_eq!(
            wav_frac[44..].len(),
            pcm_1024.len(),
            "1024-sample 24 kHz chunk must not lose trailing fractional-ms samples"
        );
        assert_eq!(&wav_frac[44..], pcm_1024.as_slice());

        // 4. Matrix test across sample rates, channels, and fractional-ms chunk sizes:
        // full-track WAV export must match input PCM16 bytes bit-for-bit.
        for &sr in &[8_000u32, 16_000, 24_000, 44_100, 48_000] {
            for &ch in &[1u16, 2, 4, 8] {
                for &frames in &[160usize, 441, 882, 960, 1024, 1152] {
                    let trk_id = format!("trk_{sr}_{ch}_{frames}");
                    db.create_media_track(mk_audio_track(&trk_id, "pcm16", sr, ch))
                        .unwrap();
                    let sample_count = frames * (ch as usize);
                    let pcm: Vec<u8> = (0..sample_count)
                        .flat_map(|i| (((i * 37) % 30_000) as i16).to_le_bytes())
                        .collect();
                    db.append_media_chunk(&trk_id, 0, 0, &pcm, None, None)
                        .unwrap();
                    let wav = db
                        .slice_media_track_wav(&trk_id, 0, u64::MAX)
                        .unwrap();
                    assert_eq!(
                        &wav[44..],
                        pcm.as_slice(),
                        "bit-exact mismatch for sr={sr}, ch={ch}, frames={frames}"
                    );
                }
            }
        }

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_alaw_to_pcm16_matches_itu_g711_and_slices_wav() {
        use crate::engine::{DbConfig, TrajectDb};

        // ITU-T G.711 A-law known codewords:
        // 0xD5 -> quietest positive (+8), 0x55 -> quietest negative (-8)
        // 0xAA -> peak positive (+32256), 0x2A -> peak negative (-32256)
        assert_eq!(decode_alaw_sample(0xD5), 8);
        assert_eq!(decode_alaw_sample(0x55), -8);
        assert_eq!(decode_alaw_sample(0xAA), 32256);
        assert_eq!(decode_alaw_sample(0x2A), -32256);
        // Exact sign symmetry across all 256 codewords (bit 7 flips sign).
        for code in 0u8..=255 {
            assert_eq!(
                decode_alaw_sample(code),
                -decode_alaw_sample(code ^ 0x80),
                "A-law sign symmetry broken for codeword 0x{code:02X}"
            );
        }
        let encoded = [0xD5u8, 0x55, 0xAA, 0x2A];
        let pcm = decode_alaw_to_pcm16(&encoded);
        assert_eq!(pcm.len(), encoded.len() * 2);
        let samples: Vec<i16> = pcm
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| i16::from_le_bytes(c))
            .collect();
        assert_eq!(samples, vec![8, -8, 32256, -32256]);

        // End-to-end A-law track WAV slicing at 8 kHz mono.
        let dir = std::env::temp_dir().join(format!(
            "tdb_audio_alaw_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let tid = TraceId::new_random();
        db.create_media_track(MediaTrack {
            track_id: "trk_alaw".into(),
            trace_id: tid,
            session_id: "s1".into(),
            user_id: "u1".into(),
            track_name: "trk_alaw".into(),
            modality: "AUDIO".into(),
            codec: "alaw".into(),
            sample_rate_hz: Some(8_000),
            channels: Some(1),
            width: None,
            height: None,
            fps: None,
            start_ns: 1_700_000_000_000_000_000,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: BTreeMap::new(),
        })
        .unwrap();
        let mut alaw_bytes = vec![0xD5u8; 4_000];
        alaw_bytes.extend(std::iter::repeat_n(0xAAu8, 4_000));
        db.append_media_chunk("trk_alaw", 0, 1000, &alaw_bytes, None, None)
            .unwrap();
        let wav = db.slice_media_track_wav("trk_alaw", 500, 1000).unwrap();
        assert_eq!(&wav[..4], b"RIFF");
        assert_eq!(wav.len(), 44 + 8_000);
        assert_eq!(i16::from_le_bytes([wav[44], wav[45]]), 32256);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
