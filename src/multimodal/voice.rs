//! First-Class Real-Time Voice Agent Telemetry, Turn-Level Latency Waterfall
//! (`VAD/EOU -> STT -> LLM TTFT -> TTS TTFB -> Voice-to-Voice`), Barge-In & Unspoken-Tail
//! Tracking, Word-Level Alignment, WebRTC/SIP QoS, and Automated Voice Diagnostics.

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoicePipelineArch {
    /// Traditional cascaded voice pipeline: VAD/EOU -> STT/ASR -> LLM -> TTS.
    Cascaded,
    /// Native multimodal speech-to-speech (e.g. OpenAI Realtime API, Gemini Live).
    SpeechToSpeech,
    /// Hybrid pipeline (native audio understanding + custom TTS or tool-calling fallback).
    Hybrid,
}

impl VoicePipelineArch {
    pub fn as_str(&self) -> &'static str {
        match self {
            VoicePipelineArch::Cascaded => "CASCADED",
            VoicePipelineArch::SpeechToSpeech => "SPEECH_TO_SPEECH",
            VoicePipelineArch::Hybrid => "HYBRID",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "SPEECH_TO_SPEECH" | "S2S" | "REALTIME" | "NATIVE_AUDIO" => {
                VoicePipelineArch::SpeechToSpeech
            }
            "HYBRID" => VoicePipelineArch::Hybrid,
            _ => VoicePipelineArch::Cascaded,
        }
    }
}

#[inline]
fn f64_eq_or_both_nan(a: f64, b: f64) -> bool {
    a == b || (a.is_nan() && b.is_nan())
}

#[inline]
fn known_positive_ms(v: f64) -> Option<f64> {
    (v.is_finite() && v > 0.0).then_some(v)
}

#[inline]
fn known_finite_f64(v: f64) -> Option<f64> {
    v.is_finite().then_some(v)
}

/// Returns `true` when Multi-Raft replicated apply below `LEVEL_VOICE_TELEMETRY_NULLS` (levels 1
/// and 2) must preserve exact `v1.13.2` voice defaults during a rolling upgrade. Direct calls and
/// level-3+ replicated apply use `VoiceSpeaker::Unknown` and `NULL`.
#[inline]
pub(crate) fn legacy_voice_telemetry_defaults_active() -> bool {
    crate::cluster::apply_level::legacy_voice_telemetry_defaults_active()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceSpeaker {
    User,
    Agent,
    System,
    Overlap,
    Unknown,
}

impl VoiceSpeaker {
    pub fn as_str(&self) -> &'static str {
        match self {
            VoiceSpeaker::User => "USER",
            VoiceSpeaker::Agent => "AGENT",
            VoiceSpeaker::System => "SYSTEM",
            VoiceSpeaker::Overlap => "OVERLAP",
            VoiceSpeaker::Unknown => "UNKNOWN",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "USER" | "CALLER" | "HUMAN" | "CUSTOMER" => VoiceSpeaker::User,
            "AGENT" | "ASSISTANT" | "BOT" | "AI" => VoiceSpeaker::Agent,
            "SYSTEM" | "IVR" => VoiceSpeaker::System,
            "OVERLAP" | "BOTH" | "CROSSTALK" => VoiceSpeaker::Overlap,
            _ => VoiceSpeaker::Unknown,
        }
    }
}

/// Word-level audio alignment timestamp (enables jumping directly to the exact millisecond
/// of a hallucination, mispronunciation, or interruption inside the audio `MediaTrack`).
#[derive(Debug, Clone, PartialEq)]
pub struct WordTimestamp {
    pub word: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub confidence: f64,
    pub speaker_id: String,
}

impl WordTimestamp {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("word".into(), JsonValue::String(self.word.clone()));
        m.insert("start_ms".into(), JsonValue::Int(self.start_ms as i64));
        m.insert("end_ms".into(), JsonValue::Int(self.end_ms as i64));
        m.insert("confidence".into(), JsonValue::Float(self.confidence));
        if !self.speaker_id.is_empty() {
            m.insert(
                "speaker_id".into(),
                JsonValue::String(self.speaker_id.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Self {
        Self {
            word: v
                .get("word")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            start_ms: v.get("start_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            end_ms: v.get("end_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            confidence: v.get("confidence").and_then(|x| x.as_f64()).unwrap_or(1.0),
            speaker_id: v
                .get("speaker_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        }
    }
}

/// Call / Room / Voice Session metadata, transport QoS, and aggregate speech dynamics.
#[derive(Debug, Clone)]
pub struct VoiceSession {
    pub session_id: String,
    pub trace_id: TraceId,
    pub conversation_id: String,
    pub user_id: String,
    /// e.g. `"webrtc"`, `"sip"`, `"pstn"`, `"websocket"`, `"livekit"`, `"pipecat"`.
    pub transport: String,
    /// `"inbound"` | `"outbound"` | `"interactive"`
    pub direction: String,
    pub pipeline_arch: VoicePipelineArch,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub stt_provider: String,
    pub llm_model: String,
    pub tts_provider: String,
    pub voice_id: String,
    pub language: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ms: u64,
    pub user_talk_ms: u64,
    pub agent_talk_ms: u64,
    pub overlap_ms: u64,
    pub longest_dead_air_ms: u64,
    /// WebRTC / VoIP network & acoustic Quality of Service (QoS).
    pub packet_loss_pct: f64,
    pub jitter_ms: f64,
    pub rtt_ms: f64,
    /// Mean Opinion Score (1.0 - 5.0); `None` when not reported (never defaulted to a fake score!).
    pub mos_score: Option<f64>,
    pub snr_db: f64,
    pub hangup_reason: String,
    pub total_cost_usd: f64,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl PartialEq for VoiceSession {
    fn eq(&self, other: &Self) -> bool {
        self.session_id == other.session_id
            && self.trace_id == other.trace_id
            && self.conversation_id == other.conversation_id
            && self.user_id == other.user_id
            && self.transport == other.transport
            && self.direction == other.direction
            && self.pipeline_arch == other.pipeline_arch
            && self.codec == other.codec
            && self.sample_rate_hz == other.sample_rate_hz
            && self.channels == other.channels
            && self.stt_provider == other.stt_provider
            && self.llm_model == other.llm_model
            && self.tts_provider == other.tts_provider
            && self.voice_id == other.voice_id
            && self.language == other.language
            && self.start_ns == other.start_ns
            && self.end_ns == other.end_ns
            && self.duration_ms == other.duration_ms
            && self.user_talk_ms == other.user_talk_ms
            && self.agent_talk_ms == other.agent_talk_ms
            && self.overlap_ms == other.overlap_ms
            && self.longest_dead_air_ms == other.longest_dead_air_ms
            && f64_eq_or_both_nan(self.packet_loss_pct, other.packet_loss_pct)
            && f64_eq_or_both_nan(self.jitter_ms, other.jitter_ms)
            && f64_eq_or_both_nan(self.rtt_ms, other.rtt_ms)
            && self.mos_score == other.mos_score
            && f64_eq_or_both_nan(self.snr_db, other.snr_db)
            && self.hangup_reason == other.hangup_reason
            && f64_eq_or_both_nan(self.total_cost_usd, other.total_cost_usd)
            && self.attributes == other.attributes
    }
}

impl Default for VoiceSession {
    fn default() -> Self {
        let now = now_unix_nanos();
        Self {
            session_id: format!("vs_{}", SpanId::new_random().to_hex()),
            trace_id: TraceId::new_random(),
            conversation_id: String::new(),
            user_id: String::new(),
            transport: "webrtc".into(),
            direction: "inbound".into(),
            pipeline_arch: VoicePipelineArch::Cascaded,
            codec: "pcm16".into(),
            sample_rate_hz: 16_000,
            channels: 1,
            stt_provider: String::new(),
            llm_model: String::new(),
            tts_provider: String::new(),
            voice_id: String::new(),
            language: String::new(),
            start_ns: now,
            end_ns: now,
            duration_ms: 0,
            user_talk_ms: 0,
            agent_talk_ms: 0,
            overlap_ms: 0,
            longest_dead_air_ms: 0,
            packet_loss_pct: f64::NAN,
            jitter_ms: f64::NAN,
            rtt_ms: f64::NAN,
            mos_score: None,
            snr_db: f64::NAN,
            hangup_reason: String::new(),
            total_cost_usd: 0.0,
            attributes: BTreeMap::new(),
        }
    }
}

impl VoiceSession {
    pub fn lsm_key(&self) -> String {
        format!("{}:{}", self.trace_id.to_hex(), self.session_id)
    }

    pub fn talk_to_listen_ratio(&self) -> f64 {
        if self.user_talk_ms == 0 {
            if self.agent_talk_ms > 0 {
                self.agent_talk_ms as f64
            } else {
                0.0
            }
        } else {
            (self.agent_talk_ms as f64) / (self.user_talk_ms as f64)
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let legacy = legacy_voice_telemetry_defaults_active();
        let mut m = BTreeMap::new();
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert(
            "conversation_id".into(),
            JsonValue::String(self.conversation_id.clone()),
        );
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("transport".into(), JsonValue::String(self.transport.clone()));
        m.insert("direction".into(), JsonValue::String(self.direction.clone()));
        m.insert(
            "pipeline_arch".into(),
            JsonValue::String(self.pipeline_arch.as_str().into()),
        );
        m.insert("codec".into(), JsonValue::String(self.codec.clone()));
        m.insert(
            "sample_rate_hz".into(),
            JsonValue::Int(self.sample_rate_hz as i64),
        );
        m.insert("channels".into(), JsonValue::Int(self.channels as i64));
        m.insert(
            "stt_provider".into(),
            JsonValue::String(self.stt_provider.clone()),
        );
        m.insert("llm_model".into(), JsonValue::String(self.llm_model.clone()));
        m.insert(
            "tts_provider".into(),
            JsonValue::String(self.tts_provider.clone()),
        );
        m.insert("voice_id".into(), JsonValue::String(self.voice_id.clone()));
        m.insert(
            "language".into(),
            if legacy {
                JsonValue::String(self.language.clone())
            } else if self.language.is_empty() {
                JsonValue::Null
            } else {
                JsonValue::String(self.language.clone())
            },
        );
        m.insert("start_ns".into(), JsonValue::Int(self.start_ns as i64));
        m.insert("end_ns".into(), JsonValue::Int(self.end_ns as i64));
        m.insert("duration_ms".into(), JsonValue::Int(self.duration_ms as i64));
        m.insert(
            "user_talk_ms".into(),
            JsonValue::Int(self.user_talk_ms as i64),
        );
        m.insert(
            "agent_talk_ms".into(),
            JsonValue::Int(self.agent_talk_ms as i64),
        );
        m.insert("overlap_ms".into(), JsonValue::Int(self.overlap_ms as i64));
        m.insert(
            "longest_dead_air_ms".into(),
            JsonValue::Int(self.longest_dead_air_ms as i64),
        );
        m.insert(
            "packet_loss_pct".into(),
            known_finite_f64(self.packet_loss_pct)
                .map(JsonValue::Float)
                .unwrap_or_else(|| {
                    if legacy {
                        JsonValue::Float(0.0)
                    } else {
                        JsonValue::Null
                    }
                }),
        );
        m.insert(
            "jitter_ms".into(),
            known_finite_f64(self.jitter_ms)
                .map(JsonValue::Float)
                .unwrap_or_else(|| {
                    if legacy {
                        JsonValue::Float(0.0)
                    } else {
                        JsonValue::Null
                    }
                }),
        );
        m.insert(
            "rtt_ms".into(),
            known_finite_f64(self.rtt_ms)
                .map(JsonValue::Float)
                .unwrap_or_else(|| {
                    if legacy {
                        JsonValue::Float(0.0)
                    } else {
                        JsonValue::Null
                    }
                }),
        );
        if let Some(mos) = self.mos_score {
            m.insert("mos_score".into(), JsonValue::Float(mos));
        }
        m.insert(
            "snr_db".into(),
            known_finite_f64(self.snr_db)
                .map(JsonValue::Float)
                .unwrap_or_else(|| {
                    if legacy {
                        JsonValue::Float(25.0)
                    } else {
                        JsonValue::Null
                    }
                }),
        );
        m.insert(
            "hangup_reason".into(),
            if legacy {
                JsonValue::String(self.hangup_reason.clone())
            } else if self.hangup_reason.is_empty() {
                JsonValue::Null
            } else {
                JsonValue::String(self.hangup_reason.clone())
            },
        );
        m.insert(
            "total_cost_usd".into(),
            JsonValue::Float(self.total_cost_usd),
        );
        if !self.attributes.is_empty() {
            m.insert(
                "attributes".into(),
                JsonValue::Object(self.attributes.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let legacy = legacy_voice_telemetry_defaults_active();
        let now = now_unix_nanos();
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        let start_ns = v.get("start_ns").and_then(|x| x.as_u64()).unwrap_or(now);
        let end_ns = v.get("end_ns").and_then(|x| x.as_u64()).unwrap_or(start_ns);
        let duration_ms = v
            .get("duration_ms")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(|| end_ns.saturating_sub(start_ns) / 1_000_000);
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        Ok(Self {
            session_id: v
                .get("session_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("vs_{}", SpanId::new_random().to_hex())),
            trace_id,
            conversation_id: v
                .get("conversation_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            transport: v
                .get("transport")
                .and_then(|x| x.as_str())
                .unwrap_or("webrtc")
                .to_string(),
            direction: v
                .get("direction")
                .and_then(|x| x.as_str())
                .unwrap_or("inbound")
                .to_string(),
            pipeline_arch: VoicePipelineArch::from_str_loose(
                v.get("pipeline_arch")
                    .and_then(|x| x.as_str())
                    .unwrap_or("CASCADED"),
            ),
            codec: v
                .get("codec")
                .and_then(|x| x.as_str())
                .unwrap_or("pcm16")
                .to_string(),
            sample_rate_hz: v
                .get("sample_rate_hz")
                .and_then(|x| x.as_u64())
                .unwrap_or(16_000) as u32,
            channels: v.get("channels").and_then(|x| x.as_u64()).unwrap_or(1) as u16,
            stt_provider: v
                .get("stt_provider")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            llm_model: v
                .get("llm_model")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            tts_provider: v
                .get("tts_provider")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            voice_id: v
                .get("voice_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            language: v
                .get("language")
                .and_then(|x| x.as_str())
                .unwrap_or(if legacy { "en-US" } else { "" })
                .to_string(),
            start_ns,
            end_ns,
            duration_ms,
            user_talk_ms: v.get("user_talk_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            agent_talk_ms: v.get("agent_talk_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            overlap_ms: v.get("overlap_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            longest_dead_air_ms: v
                .get("longest_dead_air_ms")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            packet_loss_pct: v
                .get("packet_loss_pct")
                .and_then(|x| x.as_f64())
                .unwrap_or(if legacy { 0.0 } else { f64::NAN }),
            jitter_ms: v
                .get("jitter_ms")
                .and_then(|x| x.as_f64())
                .unwrap_or(if legacy { 0.0 } else { f64::NAN }),
            rtt_ms: v
                .get("rtt_ms")
                .and_then(|x| x.as_f64())
                .unwrap_or(if legacy { 0.0 } else { f64::NAN }),
            mos_score: v.get("mos_score").and_then(|x| x.as_f64()),
            snr_db: v
                .get("snr_db")
                .and_then(|x| x.as_f64())
                .unwrap_or(if legacy { 25.0 } else { f64::NAN }),
            hangup_reason: v
                .get("hangup_reason")
                .and_then(|x| x.as_str())
                .unwrap_or(if legacy { "completed" } else { "" })
                .to_string(),
            total_cost_usd: v
                .get("total_cost_usd")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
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

/// One conversational voice turn capturing the exact sub-second waterfall
/// (`VAD/EOU -> STT -> LLM TTFT -> TTS TTFB -> Voice-to-Voice`), barge-in / unspoken-tail
/// divergence, prosody/acoustics, word-level audio alignment, and optional cross-modal embedding.
#[derive(Debug, Clone)]
pub struct VoiceTurn {
    pub turn_id: String,
    pub session_id: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub user_id: String,
    pub turn_index: u32,
    pub speaker: VoiceSpeaker,
    /// Exact nanosecond timestamps across the real-time voice pipeline.
    pub speech_start_ns: u64,
    pub speech_end_ns: u64,
    pub eou_detected_ns: Option<u64>,
    pub stt_final_ns: Option<u64>,
    pub llm_first_token_ns: Option<u64>,
    pub tts_first_audio_ns: Option<u64>,
    pub playback_end_ns: Option<u64>,
    /// Pipeline component latencies in milliseconds (auto-derived from timestamps if 0).
    pub vad_eou_ms: f64,
    pub stt_latency_ms: f64,
    pub llm_ttft_ms: f64,
    pub tts_ttfb_ms: f64,
    /// End-to-end Voice-to-Voice latency (User end-of-speech -> First audible agent audio byte).
    pub v2v_latency_ms: f64,
    pub duration_ms: f64,
    /// Barge-in / Interruption telemetry.
    pub interrupted: bool,
    pub false_interruption: bool,
    pub interrupted_at_ms: Option<u64>,
    pub overlap_ms: u64,
    /// What was actually heard/spoken over audio vs. full LLM-generated text (captures cut-off tail!).
    pub spoken_text: String,
    pub generated_text: String,
    /// Speech recognition & prosody telemetry.
    pub asr_confidence: f64,
    pub wer_estimate: Option<f64>,
    pub emotion: String,
    pub sentiment_score: f64,
    pub speaking_rate_wpm: f64,
    /// Acoustic signal quality (populated from DSP or WebRTC stats).
    pub rms_dbfs: Option<f64>,
    pub peak_dbfs: Option<f64>,
    pub snr_db: Option<f64>,
    pub clipping_samples: u64,
    /// Direct slice pointer into `MediaTrack` for exact millisecond playback.
    pub audio_track_id: Option<String>,
    pub audio_start_ms: Option<u64>,
    pub audio_end_ms: Option<u64>,
    /// Word-level alignment timestamps.
    pub words: Vec<WordTimestamp>,
    /// Optional audio/multimodal dense vector embedding (e.g. CLAP / Whisper / HuBERT / WavLM).
    pub embedding: Option<Vec<f32>>,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl PartialEq for VoiceTurn {
    fn eq(&self, other: &Self) -> bool {
        self.turn_id == other.turn_id
            && self.session_id == other.session_id
            && self.trace_id == other.trace_id
            && self.span_id == other.span_id
            && self.user_id == other.user_id
            && self.turn_index == other.turn_index
            && self.speaker == other.speaker
            && self.speech_start_ns == other.speech_start_ns
            && self.speech_end_ns == other.speech_end_ns
            && self.eou_detected_ns == other.eou_detected_ns
            && self.stt_final_ns == other.stt_final_ns
            && self.llm_first_token_ns == other.llm_first_token_ns
            && self.tts_first_audio_ns == other.tts_first_audio_ns
            && self.playback_end_ns == other.playback_end_ns
            && f64_eq_or_both_nan(self.vad_eou_ms, other.vad_eou_ms)
            && f64_eq_or_both_nan(self.stt_latency_ms, other.stt_latency_ms)
            && f64_eq_or_both_nan(self.llm_ttft_ms, other.llm_ttft_ms)
            && f64_eq_or_both_nan(self.tts_ttfb_ms, other.tts_ttfb_ms)
            && f64_eq_or_both_nan(self.v2v_latency_ms, other.v2v_latency_ms)
            && f64_eq_or_both_nan(self.duration_ms, other.duration_ms)
            && self.interrupted == other.interrupted
            && self.false_interruption == other.false_interruption
            && self.interrupted_at_ms == other.interrupted_at_ms
            && self.overlap_ms == other.overlap_ms
            && self.spoken_text == other.spoken_text
            && self.generated_text == other.generated_text
            && f64_eq_or_both_nan(self.asr_confidence, other.asr_confidence)
            && self.wer_estimate == other.wer_estimate
            && self.emotion == other.emotion
            && f64_eq_or_both_nan(self.sentiment_score, other.sentiment_score)
            && f64_eq_or_both_nan(self.speaking_rate_wpm, other.speaking_rate_wpm)
            && self.rms_dbfs == other.rms_dbfs
            && self.peak_dbfs == other.peak_dbfs
            && self.snr_db == other.snr_db
            && self.clipping_samples == other.clipping_samples
            && self.audio_track_id == other.audio_track_id
            && self.audio_start_ms == other.audio_start_ms
            && self.audio_end_ms == other.audio_end_ms
            && self.words == other.words
            && self.embedding == other.embedding
            && self.attributes == other.attributes
    }
}

impl Default for VoiceTurn {
    fn default() -> Self {
        let now = now_unix_nanos();
        Self {
            turn_id: format!("vt_{}", SpanId::new_random().to_hex()),
            session_id: String::new(),
            trace_id: TraceId::new_random(),
            span_id: None,
            user_id: String::new(),
            turn_index: 0,
            speaker: VoiceSpeaker::Unknown,
            speech_start_ns: now,
            speech_end_ns: now,
            eou_detected_ns: None,
            stt_final_ns: None,
            llm_first_token_ns: None,
            tts_first_audio_ns: None,
            playback_end_ns: None,
            vad_eou_ms: 0.0,
            stt_latency_ms: 0.0,
            llm_ttft_ms: 0.0,
            tts_ttfb_ms: 0.0,
            v2v_latency_ms: 0.0,
            duration_ms: 0.0,
            interrupted: false,
            false_interruption: false,
            interrupted_at_ms: None,
            overlap_ms: 0,
            spoken_text: String::new(),
            generated_text: String::new(),
            asr_confidence: f64::NAN,
            wer_estimate: None,
            emotion: String::new(),
            sentiment_score: 0.0,
            speaking_rate_wpm: 0.0,
            rms_dbfs: None,
            peak_dbfs: None,
            snr_db: None,
            clipping_samples: 0,
            audio_track_id: None,
            audio_start_ms: None,
            audio_end_ms: None,
            words: Vec::new(),
            embedding: None,
            attributes: BTreeMap::new(),
        }
    }
}

impl VoiceTurn {
    pub fn lsm_key(&self) -> String {
        format!(
            "{}:{:06}:{}",
            self.trace_id.to_hex(),
            self.turn_index,
            self.turn_id
        )
    }

    pub fn known_vad_eou_ms(&self) -> Option<f64> {
        known_positive_ms(self.vad_eou_ms)
    }

    pub fn known_stt_latency_ms(&self) -> Option<f64> {
        known_positive_ms(self.stt_latency_ms)
    }

    pub fn known_llm_ttft_ms(&self) -> Option<f64> {
        known_positive_ms(self.llm_ttft_ms)
    }

    pub fn known_tts_ttfb_ms(&self) -> Option<f64> {
        known_positive_ms(self.tts_ttfb_ms)
    }

    pub fn known_v2v_latency_ms(&self) -> Option<f64> {
        known_positive_ms(self.v2v_latency_ms)
    }

    pub fn known_asr_confidence(&self) -> Option<f64> {
        known_finite_f64(self.asr_confidence)
    }

    pub fn has_out_of_order_timestamps(&self) -> bool {
        // Verify non-decreasing monotonicity across all present pipeline stage timestamps,
        // including non-adjacent pairs when an intermediate timestamp is omitted.
        let mut prev: Option<u64> = (self.speech_end_ns > 0).then_some(self.speech_end_ns);
        for ts in [
            self.eou_detected_ns,
            self.stt_final_ns,
            self.llm_first_token_ns,
            self.tts_first_audio_ns,
            self.playback_end_ns,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(p) = prev
                && ts < p
            {
                return true;
            }
            prev = Some(ts);
        }
        false
    }

    /// Derive missing latency waterfall fields from nanosecond timestamps when timestamps are
    /// strictly ordered. Out-of-order or missing stages remain unknown (never stored as 0 ms in
    /// JSON/SQL, and partial stage sums are never stored as complete voice-to-voice latency).
    pub fn normalize_latencies(&mut self) {
        if legacy_voice_telemetry_defaults_active() {
            // Preserve exact v1.13.2 normalization below LEVEL_VOICE_TELEMETRY_NULLS:
            // retain explicit negative latencies, derive stages with `>=`, and fall back to the
            // stage sum when `tts_first_audio_ns` is missing, earlier than `speech_end_ns`, or
            // `speech_end_ns == 0`.
            if self.vad_eou_ms <= 0.0
                && let Some(eou) = self.eou_detected_ns
                && eou >= self.speech_end_ns
            {
                self.vad_eou_ms = (eou - self.speech_end_ns) as f64 / 1e6;
            }
            if self.stt_latency_ms <= 0.0
                && let (Some(eou), Some(stt)) = (self.eou_detected_ns, self.stt_final_ns)
                && stt >= eou
            {
                self.stt_latency_ms = (stt - eou) as f64 / 1e6;
            }
            if self.llm_ttft_ms <= 0.0
                && let (Some(stt), Some(llm)) = (self.stt_final_ns, self.llm_first_token_ns)
                && llm >= stt
            {
                self.llm_ttft_ms = (llm - stt) as f64 / 1e6;
            }
            if self.tts_ttfb_ms <= 0.0
                && let (Some(llm), Some(tts)) = (self.llm_first_token_ns, self.tts_first_audio_ns)
                && tts >= llm
            {
                self.tts_ttfb_ms = (tts - llm) as f64 / 1e6;
            }
            if self.v2v_latency_ms <= 0.0 {
                if let Some(tts) = self.tts_first_audio_ns
                    && tts >= self.speech_end_ns
                    && self.speech_end_ns > 0
                {
                    self.v2v_latency_ms = (tts - self.speech_end_ns) as f64 / 1e6;
                } else {
                    let sum =
                        self.vad_eou_ms + self.stt_latency_ms + self.llm_ttft_ms + self.tts_ttfb_ms;
                    if sum > 0.0 {
                        self.v2v_latency_ms = sum;
                    }
                }
            }
            if self.duration_ms <= 0.0 && self.speech_end_ns > self.speech_start_ns {
                self.duration_ms = (self.speech_end_ns - self.speech_start_ns) as f64 / 1e6;
            }
            if self.speaking_rate_wpm <= 0.0
                && self.duration_ms > 500.0
                && !self.spoken_text.is_empty()
            {
                let words = self.spoken_text.split_whitespace().count() as f64;
                self.speaking_rate_wpm = words / (self.duration_ms / 60_000.0);
            }
            return;
        }
        if !self.vad_eou_ms.is_finite() || self.vad_eou_ms <= 0.0 {
            self.vad_eou_ms = 0.0;
            if let Some(eou) = self.eou_detected_ns
                && self.speech_end_ns > 0
                && eou > self.speech_end_ns
            {
                self.vad_eou_ms = (eou - self.speech_end_ns) as f64 / 1e6;
            }
        }
        if !self.stt_latency_ms.is_finite() || self.stt_latency_ms <= 0.0 {
            self.stt_latency_ms = 0.0;
            if let (Some(eou), Some(stt)) = (self.eou_detected_ns, self.stt_final_ns)
                && stt > eou
            {
                self.stt_latency_ms = (stt - eou) as f64 / 1e6;
            }
        }
        if !self.llm_ttft_ms.is_finite() || self.llm_ttft_ms <= 0.0 {
            self.llm_ttft_ms = 0.0;
            if let (Some(stt), Some(llm)) = (self.stt_final_ns, self.llm_first_token_ns)
                && llm > stt
            {
                self.llm_ttft_ms = (llm - stt) as f64 / 1e6;
            }
        }
        if !self.tts_ttfb_ms.is_finite() || self.tts_ttfb_ms <= 0.0 {
            self.tts_ttfb_ms = 0.0;
            if let (Some(llm), Some(tts)) = (self.llm_first_token_ns, self.tts_first_audio_ns)
                && tts > llm
            {
                self.tts_ttfb_ms = (tts - llm) as f64 / 1e6;
            }
        }
        if !self.v2v_latency_ms.is_finite() || self.v2v_latency_ms <= 0.0 {
            self.v2v_latency_ms = 0.0;
            if let Some(tts) = self.tts_first_audio_ns {
                if tts > self.speech_end_ns && self.speech_end_ns > 0 {
                    self.v2v_latency_ms = (tts - self.speech_end_ns) as f64 / 1e6;
                }
            } else if let (Some(v), Some(s), Some(l), Some(t)) = (
                self.known_vad_eou_ms(),
                self.known_stt_latency_ms(),
                self.known_llm_ttft_ms(),
                self.known_tts_ttfb_ms(),
            ) {
                // Only synthesize end-to-end latency from stage timings when every stage is known.
                self.v2v_latency_ms = v + s + l + t;
            }
        }
        if self.duration_ms <= 0.0 && self.speech_end_ns > self.speech_start_ns {
            self.duration_ms = (self.speech_end_ns - self.speech_start_ns) as f64 / 1e6;
        }
        if self.speaking_rate_wpm <= 0.0 && self.duration_ms > 500.0 && !self.spoken_text.is_empty()
        {
            let words = self.spoken_text.split_whitespace().count() as f64;
            self.speaking_rate_wpm = words / (self.duration_ms / 60_000.0);
        }
    }

    /// Number of LLM-generated characters that were cut off before the user ever heard them
    /// (critical for voice RL/evals and preventing conversational context desynchronization!).
    pub fn unspoken_tail_chars(&self) -> usize {
        if self.generated_text.len() > self.spoken_text.len() {
            self.generated_text.len() - self.spoken_text.len()
        } else {
            0
        }
    }

    pub fn searchable_text(&self) -> String {
        let mut parts = vec![self.speaker.as_str().to_string(), self.emotion.clone()];
        if !self.spoken_text.is_empty() {
            parts.push(self.spoken_text.clone());
        }
        if !self.generated_text.is_empty() && self.generated_text != self.spoken_text {
            parts.push(self.generated_text.clone());
        }
        parts.join(" ")
    }

    pub fn to_json(&self) -> JsonValue {
        let legacy = legacy_voice_telemetry_defaults_active();
        let mut m = BTreeMap::new();
        m.insert("turn_id".into(), JsonValue::String(self.turn_id.clone()));
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        if let Some(s) = self.span_id {
            m.insert("span_id".into(), JsonValue::String(s.to_hex()));
        }
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("turn_index".into(), JsonValue::Int(self.turn_index as i64));
        m.insert(
            "speaker".into(),
            JsonValue::String(
                if legacy && self.speaker == VoiceSpeaker::Unknown {
                    "AGENT".into()
                } else {
                    self.speaker.as_str().into()
                },
            ),
        );
        m.insert(
            "speech_start_ns".into(),
            JsonValue::Int(self.speech_start_ns as i64),
        );
        m.insert(
            "speech_end_ns".into(),
            JsonValue::Int(self.speech_end_ns as i64),
        );
        if let Some(v) = self.eou_detected_ns {
            m.insert("eou_detected_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.stt_final_ns {
            m.insert("stt_final_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.llm_first_token_ns {
            m.insert("llm_first_token_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.tts_first_audio_ns {
            m.insert("tts_first_audio_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.playback_end_ns {
            m.insert("playback_end_ns".into(), JsonValue::Int(v as i64));
        }
        let stage_val = |raw: f64, known: Option<f64>| {
            if legacy {
                JsonValue::Float(if raw.is_finite() { raw } else { 0.0 })
            } else {
                known.map(JsonValue::Float).unwrap_or(JsonValue::Null)
            }
        };
        m.insert(
            "vad_eou_ms".into(),
            stage_val(self.vad_eou_ms, self.known_vad_eou_ms()),
        );
        m.insert(
            "stt_latency_ms".into(),
            stage_val(self.stt_latency_ms, self.known_stt_latency_ms()),
        );
        m.insert(
            "llm_ttft_ms".into(),
            stage_val(self.llm_ttft_ms, self.known_llm_ttft_ms()),
        );
        m.insert(
            "tts_ttfb_ms".into(),
            stage_val(self.tts_ttfb_ms, self.known_tts_ttfb_ms()),
        );
        m.insert(
            "v2v_latency_ms".into(),
            stage_val(self.v2v_latency_ms, self.known_v2v_latency_ms()),
        );
        m.insert("duration_ms".into(), JsonValue::Float(self.duration_ms));
        m.insert("interrupted".into(), JsonValue::Bool(self.interrupted));
        m.insert(
            "false_interruption".into(),
            JsonValue::Bool(self.false_interruption),
        );
        if let Some(v) = self.interrupted_at_ms {
            m.insert("interrupted_at_ms".into(), JsonValue::Int(v as i64));
        }
        m.insert("overlap_ms".into(), JsonValue::Int(self.overlap_ms as i64));
        m.insert(
            "spoken_text".into(),
            JsonValue::String(self.spoken_text.clone()),
        );
        m.insert(
            "generated_text".into(),
            JsonValue::String(self.generated_text.clone()),
        );
        m.insert(
            "unspoken_tail_chars".into(),
            JsonValue::Int(self.unspoken_tail_chars() as i64),
        );
        m.insert(
            "asr_confidence".into(),
            self.known_asr_confidence()
                .map(JsonValue::Float)
                .unwrap_or_else(|| {
                    if legacy {
                        JsonValue::Float(1.0)
                    } else {
                        JsonValue::Null
                    }
                }),
        );
        if let Some(w) = self.wer_estimate {
            m.insert("wer_estimate".into(), JsonValue::Float(w));
        }
        m.insert(
            "emotion".into(),
            if legacy {
                JsonValue::String(self.emotion.clone())
            } else if self.emotion.is_empty() {
                JsonValue::Null
            } else {
                JsonValue::String(self.emotion.clone())
            },
        );
        m.insert(
            "sentiment_score".into(),
            JsonValue::Float(self.sentiment_score),
        );
        m.insert(
            "speaking_rate_wpm".into(),
            JsonValue::Float(self.speaking_rate_wpm),
        );
        if let Some(v) = self.rms_dbfs {
            m.insert("rms_dbfs".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.peak_dbfs {
            m.insert("peak_dbfs".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.snr_db {
            m.insert("snr_db".into(), JsonValue::Float(v));
        }
        m.insert(
            "clipping_samples".into(),
            JsonValue::Int(self.clipping_samples as i64),
        );
        if let Some(ref tid) = self.audio_track_id {
            m.insert("audio_track_id".into(), JsonValue::String(tid.clone()));
        }
        if let Some(v) = self.audio_start_ms {
            m.insert("audio_start_ms".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.audio_end_ms {
            m.insert("audio_end_ms".into(), JsonValue::Int(v as i64));
        }
        if !self.words.is_empty() {
            m.insert(
                "words".into(),
                JsonValue::Array(self.words.iter().map(|w| w.to_json()).collect()),
            );
        }
        if let Some(ref emb) = self.embedding {
            m.insert(
                "embedding".into(),
                JsonValue::Array(emb.iter().map(|&f| JsonValue::Float(f as f64)).collect()),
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
        let legacy = legacy_voice_telemetry_defaults_active();
        let now = now_unix_nanos();
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        let span_id = v
            .get("span_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .and_then(|s| SpanId::parse_flexible(s).ok());
        let words = match v.get("words") {
            Some(JsonValue::Array(arr)) => arr.iter().map(WordTimestamp::from_json).collect(),
            _ => Vec::new(),
        };
        let embedding = crate::model::span::parse_optional_embedding(v)?;
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        let mut turn = Self {
            turn_id: v
                .get("turn_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("vt_{}", SpanId::new_random().to_hex())),
            session_id: v
                .get("session_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            trace_id,
            span_id,
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            turn_index: v.get("turn_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            speaker: if legacy {
                match v.get("speaker").and_then(|x| x.as_str()) {
                    Some(s) => match s.trim().to_ascii_uppercase().as_str() {
                        "AGENT" | "ASSISTANT" | "BOT" | "AI" => VoiceSpeaker::Agent,
                        "SYSTEM" | "IVR" => VoiceSpeaker::System,
                        "OVERLAP" | "BOTH" | "CROSSTALK" => VoiceSpeaker::Overlap,
                        _ => VoiceSpeaker::User,
                    },
                    None => VoiceSpeaker::Agent,
                }
            } else {
                v.get("speaker")
                    .and_then(|x| x.as_str())
                    .map(VoiceSpeaker::from_str_loose)
                    .unwrap_or(VoiceSpeaker::Unknown)
            },
            speech_start_ns: v
                .get("speech_start_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(now),
            speech_end_ns: v
                .get("speech_end_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(now),
            eou_detected_ns: v.get("eou_detected_ns").and_then(|x| x.as_u64()),
            stt_final_ns: v.get("stt_final_ns").and_then(|x| x.as_u64()),
            llm_first_token_ns: v.get("llm_first_token_ns").and_then(|x| x.as_u64()),
            tts_first_audio_ns: v.get("tts_first_audio_ns").and_then(|x| x.as_u64()),
            playback_end_ns: v.get("playback_end_ns").and_then(|x| x.as_u64()),
            vad_eou_ms: v.get("vad_eou_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            stt_latency_ms: v
                .get("stt_latency_ms")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            llm_ttft_ms: v.get("llm_ttft_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            tts_ttfb_ms: v.get("tts_ttfb_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            v2v_latency_ms: v
                .get("v2v_latency_ms")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            duration_ms: v.get("duration_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            interrupted: v
                .get("interrupted")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            false_interruption: v
                .get("false_interruption")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            interrupted_at_ms: v.get("interrupted_at_ms").and_then(|x| x.as_u64()),
            overlap_ms: v.get("overlap_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            spoken_text: v
                .get("spoken_text")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            generated_text: v
                .get("generated_text")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            asr_confidence: v
                .get("asr_confidence")
                .and_then(|x| x.as_f64())
                .unwrap_or(if legacy { 1.0 } else { f64::NAN }),
            wer_estimate: v.get("wer_estimate").and_then(|x| x.as_f64()),
            emotion: v
                .get("emotion")
                .and_then(|x| x.as_str())
                .unwrap_or(if legacy { "neutral" } else { "" })
                .to_string(),
            sentiment_score: v
                .get("sentiment_score")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            speaking_rate_wpm: v
                .get("speaking_rate_wpm")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            rms_dbfs: v.get("rms_dbfs").and_then(|x| x.as_f64()),
            peak_dbfs: v.get("peak_dbfs").and_then(|x| x.as_f64()),
            snr_db: v.get("snr_db").and_then(|x| x.as_f64()),
            clipping_samples: v
                .get("clipping_samples")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            audio_track_id: v
                .get("audio_track_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            audio_start_ms: v.get("audio_start_ms").and_then(|x| x.as_u64()),
            audio_end_ms: v.get("audio_end_ms").and_then(|x| x.as_u64()),
            words,
            embedding,
            attributes,
        };
        turn.normalize_latencies();
        Ok(turn)
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Automated Voice Agent Pipeline Diagnostics Report (`ANALYZE VOICE`).
#[derive(Debug, Clone)]
pub struct VoiceDiagnosticsReport {
    pub target_id: String,
    pub total_turns: usize,
    pub agent_turns: usize,
    pub user_turns: usize,
    pub p50_v2v_ms: Option<f64>,
    pub p95_v2v_ms: Option<f64>,
    pub avg_vad_eou_ms: Option<f64>,
    pub avg_stt_ms: Option<f64>,
    pub avg_llm_ttft_ms: Option<f64>,
    pub avg_tts_ttfb_ms: Option<f64>,
    pub primary_bottleneck: String,
    pub barge_in_count: usize,
    pub false_interruption_count: usize,
    pub barge_in_rate: f64,
    pub total_overlap_ms: u64,
    pub total_unspoken_tail_chars: usize,
    pub longest_dead_air_ms: u64,
    pub talk_to_listen_ratio: f64,
    pub avg_asr_confidence: Option<f64>,
    pub total_clipping_samples: u64,
    pub mos_score: Option<f64>,
    pub packet_loss_pct: Option<f64>,
    pub anomalies: Vec<String>,
}

impl VoiceDiagnosticsReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("target_id".into(), JsonValue::String(self.target_id.clone()));
        m.insert("total_turns".into(), JsonValue::Int(self.total_turns as i64));
        m.insert("agent_turns".into(), JsonValue::Int(self.agent_turns as i64));
        m.insert("user_turns".into(), JsonValue::Int(self.user_turns as i64));
        m.insert(
            "p50_v2v_ms".into(),
            self.p50_v2v_ms
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "p95_v2v_ms".into(),
            self.p95_v2v_ms
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "avg_vad_eou_ms".into(),
            self.avg_vad_eou_ms
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "avg_stt_ms".into(),
            self.avg_stt_ms
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "avg_llm_ttft_ms".into(),
            self.avg_llm_ttft_ms
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "avg_tts_ttfb_ms".into(),
            self.avg_tts_ttfb_ms
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "primary_bottleneck".into(),
            JsonValue::String(self.primary_bottleneck.clone()),
        );
        m.insert(
            "barge_in_count".into(),
            JsonValue::Int(self.barge_in_count as i64),
        );
        m.insert(
            "false_interruption_count".into(),
            JsonValue::Int(self.false_interruption_count as i64),
        );
        m.insert("barge_in_rate".into(), JsonValue::Float(self.barge_in_rate));
        m.insert(
            "total_overlap_ms".into(),
            JsonValue::Int(self.total_overlap_ms as i64),
        );
        m.insert(
            "total_unspoken_tail_chars".into(),
            JsonValue::Int(self.total_unspoken_tail_chars as i64),
        );
        m.insert(
            "longest_dead_air_ms".into(),
            JsonValue::Int(self.longest_dead_air_ms as i64),
        );
        m.insert(
            "talk_to_listen_ratio".into(),
            JsonValue::Float(self.talk_to_listen_ratio),
        );
        m.insert(
            "avg_asr_confidence".into(),
            self.avg_asr_confidence
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "total_clipping_samples".into(),
            JsonValue::Int(self.total_clipping_samples as i64),
        );
        if let Some(mos) = self.mos_score {
            m.insert("mos_score".into(), JsonValue::Float(mos));
        } else {
            m.insert("mos_score".into(), JsonValue::Null);
        }
        m.insert(
            "packet_loss_pct".into(),
            self.packet_loss_pct
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "anomalies".into(),
            JsonValue::Array(
                self.anomalies
                    .iter()
                    .map(|a| JsonValue::String(a.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

fn percentile_sorted(vals: &mut [f64], p: f64) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((vals.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    Some(vals[idx.min(vals.len() - 1)])
}

/// Analyze a voice session & its turns to pinpoint latency bottlenecks, barge-in storms,
/// unspoken LLM context tails, dead air, crosstalk, and acoustic/network QoS issues.
pub fn analyze_voice_session(
    target_id: &str,
    session: Option<&VoiceSession>,
    turns: &[VoiceTurn],
) -> VoiceDiagnosticsReport {
    let mut sorted_turns = turns.to_vec();
    sorted_turns.sort_by_key(|t| (t.turn_index, t.speech_start_ns));

    let mut v2v = Vec::new();
    let mut vad_sum = 0.0;
    let mut vad_n = 0usize;
    let mut stt_sum = 0.0;
    let mut stt_n = 0usize;
    let mut llm_sum = 0.0;
    let mut llm_n = 0usize;
    let mut tts_sum = 0.0;
    let mut tts_n = 0usize;
    let mut out_of_order_turns = 0usize;
    let mut extreme_jump_turns = 0usize;

    let mut agent_turns = 0usize;
    let mut user_turns = 0usize;
    let mut barge_in_count = 0usize;
    let mut false_interruption_count = 0usize;
    let mut total_overlap_ms = session.map(|s| s.overlap_ms).unwrap_or(0);
    let mut total_unspoken_tail_chars = 0usize;
    let mut longest_dead_air_ms = session.map(|s| s.longest_dead_air_ms).unwrap_or(0);
    let mut asr_sum = 0.0;
    let mut asr_n = 0usize;
    let mut total_clipping_samples = 0u64;
    let mut min_snr_db: Option<f64> = session.and_then(|s| known_finite_f64(s.snr_db));
    let mut user_talk_ms = session.map(|s| s.user_talk_ms).unwrap_or(0);
    let mut agent_talk_ms = session.map(|s| s.agent_talk_ms).unwrap_or(0);
    let mut derived_user_ms = 0u64;
    let mut derived_agent_ms = 0u64;

    let mut prev_end_ns: Option<u64> = None;
    for t in &sorted_turns {
        if t.has_out_of_order_timestamps() {
            out_of_order_turns += 1;
        }
        match t.speaker {
            VoiceSpeaker::Agent => {
                agent_turns += 1;
                derived_agent_ms += t.duration_ms.max(0.0) as u64;
                if let Some(v) = t.known_v2v_latency_ms() {
                    if v > 60_000.0 {
                        extreme_jump_turns += 1;
                    } else {
                        v2v.push(v);
                    }
                }
                if let Some(v) = t.known_vad_eou_ms() {
                    vad_sum += v;
                    vad_n += 1;
                }
                if let Some(v) = t.known_stt_latency_ms() {
                    stt_sum += v;
                    stt_n += 1;
                }
                if let Some(v) = t.known_llm_ttft_ms() {
                    llm_sum += v;
                    llm_n += 1;
                }
                if let Some(v) = t.known_tts_ttfb_ms() {
                    tts_sum += v;
                    tts_n += 1;
                }
            }
            VoiceSpeaker::User => {
                user_turns += 1;
                derived_user_ms += t.duration_ms.max(0.0) as u64;
                if let Some(conf) = t.known_asr_confidence() {
                    asr_sum += conf;
                    asr_n += 1;
                }
            }
            _ => {}
        }
        if t.interrupted {
            barge_in_count += 1;
        }
        if t.false_interruption {
            false_interruption_count += 1;
        }
        total_overlap_ms = total_overlap_ms.max(total_overlap_ms.saturating_add(t.overlap_ms));
        total_unspoken_tail_chars += t.unspoken_tail_chars();
        total_clipping_samples += t.clipping_samples;
        if let Some(snr) = t.snr_db.filter(|v| v.is_finite()) {
            min_snr_db = Some(min_snr_db.map_or(snr, |cur| cur.min(snr)));
        }
        if let Some(pe) = prev_end_ns
            && t.speech_start_ns > pe
        {
            let gap_ms = (t.speech_start_ns - pe) / 1_000_000;
            if gap_ms > longest_dead_air_ms {
                longest_dead_air_ms = gap_ms;
            }
        }
        let end_ref = t.playback_end_ns.unwrap_or(t.speech_end_ns);
        prev_end_ns = Some(prev_end_ns.map_or(end_ref, |p| p.max(end_ref)));
    }

    if user_talk_ms == 0 {
        user_talk_ms = derived_user_ms;
    }
    if agent_talk_ms == 0 {
        agent_talk_ms = derived_agent_ms;
    }
    let talk_to_listen_ratio = if user_talk_ms == 0 {
        0.0
    } else {
        (agent_talk_ms as f64) / (user_talk_ms as f64)
    };

    let p50_v2v_ms = percentile_sorted(&mut v2v, 0.50);
    let p95_v2v_ms = percentile_sorted(&mut v2v, 0.95);
    let avg_vad_eou_ms = (vad_n > 0).then_some(vad_sum / (vad_n as f64));
    let avg_stt_ms = (stt_n > 0).then_some(stt_sum / (stt_n as f64));
    let avg_llm_ttft_ms = (llm_n > 0).then_some(llm_sum / (llm_n as f64));
    let avg_tts_ttfb_ms = (tts_n > 0).then_some(tts_sum / (tts_n as f64));

    let components = [
        ("VAD_EOU", avg_vad_eou_ms),
        ("STT", avg_stt_ms),
        ("LLM_TTFT", avg_llm_ttft_ms),
        ("TTS_TTFB", avg_tts_ttfb_ms),
    ];
    let primary_bottleneck = components
        .iter()
        .filter_map(|(k, v)| v.filter(|x| *x > 0.0).map(|x| (*k, x)))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(k, _)| k.to_string())
        .unwrap_or_else(|| "NONE".into());

    let barge_in_rate = if agent_turns == 0 {
        0.0
    } else {
        (barge_in_count as f64) / (agent_turns as f64)
    };
    let avg_asr_confidence = (asr_n > 0).then_some(asr_sum / (asr_n as f64));
    let mos_score = session.and_then(|s| s.mos_score);
    let packet_loss_pct = session.and_then(|s| known_finite_f64(s.packet_loss_pct));

    let mut anomalies = Vec::new();
    if out_of_order_turns > 0 {
        anomalies.push(format!("OUT_OF_ORDER_TIMESTAMPS(count={out_of_order_turns})"));
    }
    if extreme_jump_turns > 0 {
        anomalies.push(format!("EXTREME_LATENCY_JUMP(count={extreme_jump_turns})"));
    }
    if let Some(p95) = p95_v2v_ms
        && p95 > 1200.0
    {
        anomalies.push(format!(
            "HIGH_V2V_LATENCY(p95={p95:.0}ms,bottleneck={primary_bottleneck})"
        ));
    }
    if barge_in_rate >= 0.4 && barge_in_count >= 2 {
        anomalies.push(format!(
            "BARGE_IN_STORM(count={barge_in_count},rate={:.0}%)",
            barge_in_rate * 100.0
        ));
    }
    if false_interruption_count >= 1 {
        anomalies.push(format!(
            "FALSE_INTERRUPTION_DETECTED(count={false_interruption_count})"
        ));
    }
    if total_unspoken_tail_chars >= 60 {
        anomalies.push(format!(
            "UNSPOKEN_CONTEXT_DESYNC(cut_off_chars={total_unspoken_tail_chars})"
        ));
    }
    if longest_dead_air_ms >= 3000 {
        anomalies.push(format!("DEAD_AIR_DETECTED(max_gap={longest_dead_air_ms}ms)"));
    }
    if total_overlap_ms >= 1500 {
        anomalies.push(format!("CROSSTALK_OVERLAP({total_overlap_ms}ms)"));
    }
    if total_clipping_samples > 0 {
        anomalies.push(format!("AUDIO_CLIPPING(samples={total_clipping_samples})"));
    }
    if let Some(snr) = min_snr_db
        && snr < 10.0
    {
        anomalies.push(format!("LOW_SNR({snr:.1}dB)"));
    }
    if let Some(loss) = packet_loss_pct
        && loss >= 2.0
    {
        anomalies.push(format!("HIGH_PACKET_LOSS({loss:.1}%)"));
    }
    if let Some(mos) = mos_score
        && mos < 3.5
    {
        anomalies.push(format!("LOW_MOS({mos:.2})"));
    }
    if let Some(conf) = avg_asr_confidence
        && conf < 0.75
    {
        anomalies.push(format!("LOW_ASR_CONFIDENCE({conf:.2})"));
    }

    VoiceDiagnosticsReport {
        target_id: target_id.to_string(),
        total_turns: sorted_turns.len(),
        agent_turns,
        user_turns,
        p50_v2v_ms,
        p95_v2v_ms,
        avg_vad_eou_ms,
        avg_stt_ms,
        avg_llm_ttft_ms,
        avg_tts_ttfb_ms,
        primary_bottleneck,
        barge_in_count,
        false_interruption_count,
        barge_in_rate,
        total_overlap_ms,
        total_unspoken_tail_chars,
        longest_dead_air_ms,
        talk_to_listen_ratio,
        avg_asr_confidence,
        total_clipping_samples,
        mos_score,
        packet_loss_pct,
        anomalies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_voice_waterfall_derivation_and_diagnostics() {
        let tid = TraceId::new_random();
        let sess = VoiceSession {
            session_id: "call_001".into(),
            trace_id: tid,
            user_id: "alice".into(),
            mos_score: Some(3.1),
            packet_loss_pct: 3.5,
            snr_db: 8.5,
            ..VoiceSession::default()
        };
        let t0_base = 1_700_000_000_000_000_000u64;
        let mut t1 = VoiceTurn {
            turn_id: "vt_1".into(),
            session_id: "call_001".into(),
            trace_id: tid,
            turn_index: 1,
            speaker: VoiceSpeaker::User,
            speech_start_ns: t0_base,
            speech_end_ns: t0_base + 2_000_000_000,
            spoken_text: "Cancel my subscription right now".into(),
            asr_confidence: 0.70,
            ..VoiceTurn::default()
        };
        t1.normalize_latencies();

        let mut t2 = VoiceTurn {
            turn_id: "vt_2".into(),
            session_id: "call_001".into(),
            trace_id: tid,
            turn_index: 2,
            speaker: VoiceSpeaker::Agent,
            speech_start_ns: t0_base + 6_000_000_000, // 4s dead air gap!
            speech_end_ns: t0_base + 2_000_000_000,   // user EOU ref
            eou_detected_ns: Some(t0_base + 2_350_000_000), // 350ms VAD
            stt_final_ns: Some(t0_base + 2_550_000_000),    // 200ms STT
            llm_first_token_ns: Some(t0_base + 3_450_000_000), // 900ms LLM bottleneck!
            tts_first_audio_ns: Some(t0_base + 3_700_000_000), // 250ms TTS -> 1700ms V2V!
            interrupted: true,
            false_interruption: true,
            overlap_ms: 1600,
            spoken_text: "Sure, I can help".into(),
            generated_text: "Sure, I can help you cancel that subscription immediately and process a full prorated refund to your card.".into(),
            clipping_samples: 12,
            ..VoiceTurn::default()
        };
        t2.normalize_latencies();
        assert!((t2.vad_eou_ms - 350.0).abs() < 1.0);
        assert!((t2.llm_ttft_ms - 900.0).abs() < 1.0);
        assert!((t2.v2v_latency_ms - 1700.0).abs() < 1.0);
        assert!(t2.unspoken_tail_chars() > 70);

        let diag = analyze_voice_session("call_001", Some(&sess), &[t1, t2]);
        assert_eq!(diag.primary_bottleneck, "LLM_TTFT");
        assert!(diag.p95_v2v_ms.is_some_and(|v| v >= 1700.0));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("HIGH_V2V_LATENCY")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("DEAD_AIR_DETECTED")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("UNSPOKEN_CONTEXT_DESYNC")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("LOW_MOS")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("HIGH_PACKET_LOSS")));
    }

    #[test]
    fn voice_unknown_and_out_of_order_telemetry_never_fabricates_zero_or_good_values() {
        // Positive control: complete ordered turn produces exact stage latencies.
        let t0 = 1_700_000_000_000_000_000u64;
        let complete = VoiceTurn::from_json(
            &json::parse(&format!(
                r#"{{
                    "turn_id": "vt_ok",
                    "session_id": "s_ok",
                    "speaker": "AGENT",
                    "speech_start_ns": {},
                    "speech_end_ns": {},
                    "eou_detected_ns": {},
                    "stt_final_ns": {},
                    "llm_first_token_ns": {},
                    "tts_first_audio_ns": {}
                }}"#,
                t0,
                t0 + 1_000_000_000,
                t0 + 1_100_000_000,
                t0 + 1_300_000_000,
                t0 + 1_800_000_000,
                t0 + 2_000_000_000
            ))
            .unwrap(),
        )
        .unwrap();
        let cj = complete.to_json();
        assert_eq!(cj.get("vad_eou_ms").and_then(|v| v.as_f64()), Some(100.0));
        assert_eq!(cj.get("stt_latency_ms").and_then(|v| v.as_f64()), Some(200.0));
        assert_eq!(cj.get("llm_ttft_ms").and_then(|v| v.as_f64()), Some(500.0));
        assert_eq!(cj.get("tts_ttfb_ms").and_then(|v| v.as_f64()), Some(200.0));
        assert_eq!(cj.get("v2v_latency_ms").and_then(|v| v.as_f64()), Some(1000.0));

        // Out-of-order stt_final_ns < eou_detected_ns and missing tts_first_audio_ns:
        // stt_latency_ms, tts_ttfb_ms, and v2v_latency_ms must be unknown (Null), never 0.0 or partial sum.
        let damaged = VoiceTurn::from_json(
            &json::parse(&format!(
                r#"{{
                    "turn_id": "vt_bad",
                    "session_id": "s_ok",
                    "speaker": "AGENT",
                    "speech_start_ns": {},
                    "speech_end_ns": {},
                    "eou_detected_ns": {},
                    "stt_final_ns": {},
                    "llm_first_token_ns": {}
                }}"#,
                t0,
                t0 + 1_000_000_000,
                t0 + 1_200_000_000,
                t0 + 1_100_000_000, // arrived 100ms BEFORE eou_detected_ns
                t0 + 1_600_000_000
            ))
            .unwrap(),
        )
        .unwrap();
        let dj = damaged.to_json();
        assert_eq!(dj.get("vad_eou_ms").and_then(|v| v.as_f64()), Some(200.0));
        assert!(
            dj.get("stt_latency_ms").is_none_or(|v| matches!(v, JsonValue::Null)),
            "out-of-order stt_latency_ms must not be stored as 0.0, got {:?}",
            dj.get("stt_latency_ms")
        );
        assert!(
            dj.get("tts_ttfb_ms").is_none_or(|v| matches!(v, JsonValue::Null)),
            "missing tts_ttfb_ms must not be stored as 0.0, got {:?}",
            dj.get("tts_ttfb_ms")
        );
        assert!(
            dj.get("v2v_latency_ms").is_none_or(|v| matches!(v, JsonValue::Null)),
            "missing tts_first_audio_ns must not synthesize a partial-sum v2v_latency_ms, got {:?}",
            dj.get("v2v_latency_ms")
        );

        // Minimal JSON objects must not invent speaker=AGENT, asr_confidence=1.0, language=en-US,
        // hangup_reason=completed, snr_db=25.0, packet_loss_pct=0.0, jitter_ms=0.0, rtt_ms=0.0.
        let empty_turn = VoiceTurn::from_json(&json::parse("{}").unwrap()).unwrap();
        let etj = empty_turn.to_json();
        assert_ne!(
            etj.get("speaker").and_then(|v| v.as_str()),
            Some("AGENT"),
            "missing speaker must not default to AGENT"
        );
        assert!(
            etj.get("asr_confidence").is_none_or(|v| matches!(v, JsonValue::Null)),
            "missing asr_confidence must not default to 1.0, got {:?}",
            etj.get("asr_confidence")
        );

        let empty_sess = VoiceSession::from_json(&json::parse("{}").unwrap()).unwrap();
        let esj = empty_sess.to_json();
        assert_ne!(
            esj.get("hangup_reason").and_then(|v| v.as_str()),
            Some("completed"),
            "missing hangup_reason must not default to 'completed'"
        );
        assert_ne!(
            esj.get("language").and_then(|v| v.as_str()),
            Some("en-US"),
            "missing language must not default to 'en-US'"
        );
        assert!(
            esj.get("snr_db").is_none_or(|v| matches!(v, JsonValue::Null)),
            "missing snr_db must not default to 25.0, got {:?}",
            esj.get("snr_db")
        );
        assert!(
            esj.get("packet_loss_pct").is_none_or(|v| matches!(v, JsonValue::Null)),
            "missing packet_loss_pct must not default to 0.0, got {:?}",
            esj.get("packet_loss_pct")
        );

        // ANALYZE VOICE must average each stage only over turns where that stage is known.
        let mut turns = vec![complete];
        for i in 0..9 {
            let partial = VoiceTurn::from_json(
                &json::parse(&format!(
                    r#"{{
                        "turn_id": "vt_p_{i}",
                        "session_id": "s_ok",
                        "speaker": "AGENT",
                        "vad_eou_ms": 50.0,
                        "stt_latency_ms": 50.0,
                        "llm_ttft_ms": 300.0,
                        "v2v_latency_ms": 1400.0
                    }}"#
                ))
                .unwrap(),
            )
            .unwrap();
            turns.push(partial);
        }
        // Only 1 turn has tts_ttfb_ms = 200ms; the other 9 have unknown tts_ttfb_ms.
        // Zero-filling would give avg_tts_ttfb_ms = 20.0ms instead of 200.0ms!
        let diag = analyze_voice_session("s_ok", None, &turns);
        assert!(
            diag.avg_tts_ttfb_ms.is_some_and(|v| (v - 200.0).abs() < 1.0),
            "avg_tts_ttfb_ms must average only known values (~200ms), got {:?}",
            diag.avg_tts_ttfb_ms
        );

        // Non-adjacent out-of-order timestamps (missing eou_detected_ns with stt_final_ns < speech_end_ns,
        // and playback_end_ns < tts_first_audio_ns) must be detected.
        let non_adj_bad = VoiceTurn {
            speech_end_ns: t0 + 2_000_000_000,
            eou_detected_ns: None,
            stt_final_ns: Some(t0 + 1_500_000_000),
            ..VoiceTurn::default()
        };
        assert!(
            non_adj_bad.has_out_of_order_timestamps(),
            "missing eou_detected_ns with stt_final_ns < speech_end_ns must flag out-of-order"
        );
        let playback_bad = VoiceTurn {
            speech_end_ns: t0 + 1_000_000_000,
            tts_first_audio_ns: Some(t0 + 2_000_000_000),
            playback_end_ns: Some(t0 + 1_900_000_000),
            ..VoiceTurn::default()
        };
        assert!(
            playback_bad.has_out_of_order_timestamps(),
            "playback_end_ns < tts_first_audio_ns must flag out-of-order"
        );

        // EXTREME_LATENCY_JUMP (> 60s) must be flagged AND excluded from v2v percentiles.
        let mut jump_turns = turns.clone();
        jump_turns.push(VoiceTurn {
            turn_id: "vt_jump".into(),
            session_id: "s_ok".into(),
            speaker: VoiceSpeaker::Agent,
            v2v_latency_ms: 200_000.0,
            ..VoiceTurn::default()
        });
        let diag_jump = analyze_voice_session("s_ok", None, &jump_turns);
        assert!(
            diag_jump
                .anomalies
                .iter()
                .any(|a| a.starts_with("EXTREME_LATENCY_JUMP")),
            "200s jump must be flagged in anomalies: {:?}",
            diag_jump.anomalies
        );
        assert!(
            diag_jump.p95_v2v_ms.is_some_and(|v| v <= 1500.0),
            "200s latency jump must be excluded from p95_v2v_ms, got {:?}",
            diag_jump.p95_v2v_ms
        );

        // When no turns have known stage timings, diagnostics report None / JSON Null (never 0.0).
        let diag_empty = analyze_voice_session("s_empty", None, std::slice::from_ref(&empty_turn));
        assert_eq!(diag_empty.p50_v2v_ms, None);
        assert_eq!(diag_empty.p95_v2v_ms, None);
        assert_eq!(diag_empty.avg_vad_eou_ms, None);
        assert_eq!(diag_empty.avg_stt_ms, None);
        assert_eq!(diag_empty.avg_llm_ttft_ms, None);
        assert_eq!(diag_empty.avg_tts_ttfb_ms, None);
        assert_eq!(diag_empty.avg_asr_confidence, None);
        assert_eq!(diag_empty.packet_loss_pct, None);
        let diag_empty_json = diag_empty.to_json();
        assert_eq!(diag_empty_json.get("p50_v2v_ms"), Some(&JsonValue::Null));
        assert_eq!(diag_empty_json.get("avg_stt_ms"), Some(&JsonValue::Null));

        // Level-1 replicated apply preserves legacy defaults during mixed-version rolling upgrades.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 77, || {
            let _l1 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::APPLY_LEVEL_MIN,
            );
            let l1_turn = VoiceTurn::from_json(&json::parse("{}").unwrap()).unwrap();
            assert_eq!(l1_turn.speaker, VoiceSpeaker::Agent);
            let l1_tj = l1_turn.to_json();
            assert_eq!(l1_tj.get("speaker").and_then(|v| v.as_str()), Some("AGENT"));
            assert_eq!(l1_tj.get("asr_confidence").and_then(|v| v.as_f64()), Some(1.0));
            assert_eq!(l1_tj.get("stt_latency_ms").and_then(|v| v.as_f64()), Some(0.0));
            let l1_sess = VoiceSession::from_json(&json::parse("{}").unwrap()).unwrap();
            let l1_sj = l1_sess.to_json();
            assert_eq!(l1_sj.get("language").and_then(|v| v.as_str()), Some("en-US"));
            assert_eq!(l1_sj.get("hangup_reason").and_then(|v| v.as_str()), Some("completed"));
            assert_eq!(l1_sj.get("snr_db").and_then(|v| v.as_f64()), Some(25.0));
        });

        // SQL queries over voice_turns and voice_sessions must also return NULL for unknown fields.
        let dir = std::env::temp_dir().join(format!(
            "tdb_voice_null_sql_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = crate::engine::TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
        db.put_voice_session(empty_sess).unwrap();
        db.put_voice_turn(damaged).unwrap();
        let q_turn = db
            .query("SELECT vad_eou_ms, stt_latency_ms, tts_ttfb_ms, v2v_latency_ms, asr_confidence FROM voice_turns")
            .unwrap();
        assert_eq!(q_turn.rows.len(), 1);
        assert_eq!(q_turn.rows[0][0].as_f64(), Some(200.0));
        assert_eq!(q_turn.rows[0][1], JsonValue::Null);
        assert_eq!(q_turn.rows[0][2], JsonValue::Null);
        assert_eq!(q_turn.rows[0][3], JsonValue::Null);
        assert_eq!(q_turn.rows[0][4], JsonValue::Null);

        let q_sess = db
            .query("SELECT language, hangup_reason, snr_db, packet_loss_pct, jitter_ms, rtt_ms FROM voice_sessions")
            .unwrap();
        assert_eq!(q_sess.rows.len(), 1);
        for (col_idx, cell) in q_sess.rows[0].iter().enumerate().take(6) {
            assert_eq!(
                *cell,
                JsonValue::Null,
                "voice_sessions unknown col {col_idx} must be NULL"
            );
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn voice_telemetry_level1_and_level2_byte_identical_to_v1132_and_level3_uses_nulls() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VOICE_TELEMETRY_NULLS};

        let tid_hex = "0102030405060708090a0b0c0d0e0f10";

        // Case 1: Omitted optional fields (default AGENT, 1.0, neutral, en-US, completed, 25.0, 0.0).
        let omitted_turn_in = format!(
            r#"{{"turn_id":"vt_omit","trace_id":"{tid_hex}","speech_start_ns":1000000,"speech_end_ns":2000000}}"#
        );
        let expected_v1132_omitted_turn = format!(
            r#"{{"asr_confidence":1.0,"clipping_samples":0,"duration_ms":1.0,"emotion":"neutral","false_interruption":false,"generated_text":"","interrupted":false,"llm_ttft_ms":0.0,"overlap_ms":0,"sentiment_score":0.0,"session_id":"","speaker":"AGENT","speaking_rate_wpm":0.0,"speech_end_ns":2000000,"speech_start_ns":1000000,"spoken_text":"","stt_latency_ms":0.0,"trace_id":"{tid_hex}","tts_ttfb_ms":0.0,"turn_id":"vt_omit","turn_index":0,"unspoken_tail_chars":0,"user_id":"","v2v_latency_ms":0.0,"vad_eou_ms":0.0}}"#
        );

        // Case 2: Unrecognized speaker text -> USER in v1.13.2 (NOT AGENT!), UNKNOWN at level 3.
        let unknown_spk_in = format!(
            r#"{{"turn_id":"vt_spk","trace_id":"{tid_hex}","speaker":"narrator","speech_start_ns":1000000,"speech_end_ns":2000000}}"#
        );
        let expected_v1132_unknown_spk = format!(
            r#"{{"asr_confidence":1.0,"clipping_samples":0,"duration_ms":1.0,"emotion":"neutral","false_interruption":false,"generated_text":"","interrupted":false,"llm_ttft_ms":0.0,"overlap_ms":0,"sentiment_score":0.0,"session_id":"","speaker":"USER","speaking_rate_wpm":0.0,"speech_end_ns":2000000,"speech_start_ns":1000000,"spoken_text":"","stt_latency_ms":0.0,"trace_id":"{tid_hex}","tts_ttfb_ms":0.0,"turn_id":"vt_spk","turn_index":0,"unspoken_tail_chars":0,"user_id":"","v2v_latency_ms":0.0,"vad_eou_ms":0.0}}"#
        );

        // Case 3: Explicit empty strings ("") stay "" in v1.13.2, become null at level 3.
        let empty_str_sess_in = format!(
            r#"{{"session_id":"vs_empty","trace_id":"{tid_hex}","start_ns":1000000,"end_ns":2000000,"language":"","hangup_reason":""}}"#
        );
        let expected_v1132_empty_str_sess = format!(
            r#"{{"agent_talk_ms":0,"channels":1,"codec":"pcm16","conversation_id":"","direction":"inbound","duration_ms":1,"end_ns":2000000,"hangup_reason":"","jitter_ms":0.0,"language":"","llm_model":"","longest_dead_air_ms":0,"overlap_ms":0,"packet_loss_pct":0.0,"pipeline_arch":"CASCADED","rtt_ms":0.0,"sample_rate_hz":16000,"session_id":"vs_empty","snr_db":25.0,"start_ns":1000000,"stt_provider":"","total_cost_usd":0.0,"trace_id":"{tid_hex}","transport":"webrtc","tts_provider":"","user_id":"","user_talk_ms":0,"voice_id":""}}"#
        );
        let empty_str_turn_in = format!(
            r#"{{"turn_id":"vt_empty","trace_id":"{tid_hex}","speaker":"","emotion":"","speech_start_ns":1000000,"speech_end_ns":2000000}}"#
        );
        let expected_v1132_empty_str_turn = format!(
            r#"{{"asr_confidence":1.0,"clipping_samples":0,"duration_ms":1.0,"emotion":"","false_interruption":false,"generated_text":"","interrupted":false,"llm_ttft_ms":0.0,"overlap_ms":0,"sentiment_score":0.0,"session_id":"","speaker":"USER","speaking_rate_wpm":0.0,"speech_end_ns":2000000,"speech_start_ns":1000000,"spoken_text":"","stt_latency_ms":0.0,"trace_id":"{tid_hex}","tts_ttfb_ms":0.0,"turn_id":"vt_empty","turn_index":0,"unspoken_tail_chars":0,"user_id":"","v2v_latency_ms":0.0,"vad_eou_ms":0.0}}"#
        );

        // Case 4: Negative latencies are preserved verbatim in v1.13.2, become null at level 3.
        let neg_lat_turn_in = format!(
            r#"{{"turn_id":"vt_neg","trace_id":"{tid_hex}","speaker":"AGENT","speech_start_ns":1000000,"speech_end_ns":2000000,"vad_eou_ms":-5.0,"stt_latency_ms":-2.5,"llm_ttft_ms":-1.0,"tts_ttfb_ms":-0.5,"v2v_latency_ms":-9.0}}"#
        );
        let expected_v1132_neg_lat_turn = format!(
            r#"{{"asr_confidence":1.0,"clipping_samples":0,"duration_ms":1.0,"emotion":"neutral","false_interruption":false,"generated_text":"","interrupted":false,"llm_ttft_ms":-1.0,"overlap_ms":0,"sentiment_score":0.0,"session_id":"","speaker":"AGENT","speaking_rate_wpm":0.0,"speech_end_ns":2000000,"speech_start_ns":1000000,"spoken_text":"","stt_latency_ms":-2.5,"trace_id":"{tid_hex}","tts_ttfb_ms":-0.5,"turn_id":"vt_neg","turn_index":0,"unspoken_tail_chars":0,"user_id":"","v2v_latency_ms":-9.0,"vad_eou_ms":-5.0}}"#
        );

        // Case 5: tts_first_audio_ns present but earlier than speech_end_ns -> falls back to stage
        // sum (300.0) in v1.13.2, null at level 3.
        let early_tts_in = format!(
            r#"{{"turn_id":"vt_early_tts","trace_id":"{tid_hex}","speaker":"AGENT","speech_start_ns":500000000,"speech_end_ns":1000000000,"eou_detected_ns":1100000000,"stt_final_ns":1300000000,"tts_first_audio_ns":900000000}}"#
        );
        let expected_v1132_early_tts = format!(
            r#"{{"asr_confidence":1.0,"clipping_samples":0,"duration_ms":500.0,"emotion":"neutral","eou_detected_ns":1100000000,"false_interruption":false,"generated_text":"","interrupted":false,"llm_ttft_ms":0.0,"overlap_ms":0,"sentiment_score":0.0,"session_id":"","speaker":"AGENT","speaking_rate_wpm":0.0,"speech_end_ns":1000000000,"speech_start_ns":500000000,"spoken_text":"","stt_final_ns":1300000000,"stt_latency_ms":200.0,"trace_id":"{tid_hex}","tts_first_audio_ns":900000000,"tts_ttfb_ms":0.0,"turn_id":"vt_early_tts","turn_index":0,"unspoken_tail_chars":0,"user_id":"","v2v_latency_ms":300.0,"vad_eou_ms":100.0}}"#
        );

        // Case 6: speech_end_ns == 0 with tts_first_audio_ns present -> vad_eou_ms = 100.0 and
        // v2v_latency_ms falls back to stage sum (100.0) in v1.13.2, null at level 3.
        let zero_end_in = format!(
            r#"{{"turn_id":"vt_zero_end","trace_id":"{tid_hex}","speaker":"AGENT","speech_start_ns":0,"speech_end_ns":0,"eou_detected_ns":100000000,"tts_first_audio_ns":500000000}}"#
        );
        let expected_v1132_zero_end = format!(
            r#"{{"asr_confidence":1.0,"clipping_samples":0,"duration_ms":0.0,"emotion":"neutral","eou_detected_ns":100000000,"false_interruption":false,"generated_text":"","interrupted":false,"llm_ttft_ms":0.0,"overlap_ms":0,"sentiment_score":0.0,"session_id":"","speaker":"AGENT","speaking_rate_wpm":0.0,"speech_end_ns":0,"speech_start_ns":0,"spoken_text":"","stt_latency_ms":0.0,"trace_id":"{tid_hex}","tts_first_audio_ns":500000000,"tts_ttfb_ms":0.0,"turn_id":"vt_zero_end","turn_index":0,"unspoken_tail_chars":0,"user_id":"","v2v_latency_ms":100.0,"vad_eou_ms":100.0}}"#
        );

        for legacy_lvl in [1u32, LEVEL_VOICE_TELEMETRY_NULLS - 1] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 80 + legacy_lvl as u64, || {
                let _lvl = ApplyLevelScope::enter(legacy_lvl);

                let t1 = VoiceTurn::from_json(&json::parse(&omitted_turn_in).unwrap()).unwrap();
                assert_eq!(
                    t1.encode_bin(),
                    expected_v1132_omitted_turn.as_bytes(),
                    "level {legacy_lvl} omitted turn bytes must match v1.13.2"
                );

                let t2 = VoiceTurn::from_json(&json::parse(&unknown_spk_in).unwrap()).unwrap();
                assert_eq!(
                    t2.encode_bin(),
                    expected_v1132_unknown_spk.as_bytes(),
                    "level {legacy_lvl} unrecognized speaker must map to USER byte-identically to v1.13.2"
                );

                let s3 = VoiceSession::from_json(&json::parse(&empty_str_sess_in).unwrap()).unwrap();
                assert_eq!(
                    s3.encode_bin(),
                    expected_v1132_empty_str_sess.as_bytes(),
                    "level {legacy_lvl} explicit empty session strings must remain empty byte-identically to v1.13.2"
                );

                let t3 = VoiceTurn::from_json(&json::parse(&empty_str_turn_in).unwrap()).unwrap();
                assert_eq!(
                    t3.encode_bin(),
                    expected_v1132_empty_str_turn.as_bytes(),
                    "level {legacy_lvl} explicit empty turn emotion/speaker must match v1.13.2"
                );

                let t4 = VoiceTurn::from_json(&json::parse(&neg_lat_turn_in).unwrap()).unwrap();
                assert_eq!(
                    t4.encode_bin(),
                    expected_v1132_neg_lat_turn.as_bytes(),
                    "level {legacy_lvl} negative latencies must be preserved byte-identically to v1.13.2"
                );

                let t5 = VoiceTurn::from_json(&json::parse(&early_tts_in).unwrap()).unwrap();
                assert_eq!(
                    t5.encode_bin(),
                    expected_v1132_early_tts.as_bytes(),
                    "level {legacy_lvl} early tts_first_audio_ns must fall back to stage sum byte-identically to v1.13.2"
                );

                let t6 = VoiceTurn::from_json(&json::parse(&zero_end_in).unwrap()).unwrap();
                assert_eq!(
                    t6.encode_bin(),
                    expected_v1132_zero_end.as_bytes(),
                    "level {legacy_lvl} speech_end_ns==0 must match v1.13.2 byte-identically"
                );
            });
        }

        // At level 3 (LEVEL_VOICE_TELEMETRY_NULLS), new UNKNOWN / NULL semantics take effect.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 83, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_VOICE_TELEMETRY_NULLS);
            let t1 = VoiceTurn::from_json(&json::parse(&omitted_turn_in).unwrap()).unwrap();
            let j1 = t1.to_json();
            assert_eq!(j1.get("speaker").and_then(|v| v.as_str()), Some("UNKNOWN"));
            assert_eq!(j1.get("asr_confidence"), Some(&JsonValue::Null));
            assert_eq!(j1.get("emotion"), Some(&JsonValue::Null));

            let t2 = VoiceTurn::from_json(&json::parse(&unknown_spk_in).unwrap()).unwrap();
            assert_eq!(t2.speaker, VoiceSpeaker::Unknown);

            let s3 = VoiceSession::from_json(&json::parse(&empty_str_sess_in).unwrap()).unwrap();
            let js3 = s3.to_json();
            assert_eq!(js3.get("language"), Some(&JsonValue::Null));
            assert_eq!(js3.get("hangup_reason"), Some(&JsonValue::Null));

            let t4 = VoiceTurn::from_json(&json::parse(&neg_lat_turn_in).unwrap()).unwrap();
            let j4 = t4.to_json();
            assert_eq!(j4.get("vad_eou_ms"), Some(&JsonValue::Null));
            assert_eq!(j4.get("v2v_latency_ms"), Some(&JsonValue::Null));

            let t5 = VoiceTurn::from_json(&json::parse(&early_tts_in).unwrap()).unwrap();
            assert_eq!(t5.to_json().get("v2v_latency_ms"), Some(&JsonValue::Null));
        });

        // Also verify SQL table projections for voice_sessions & voice_turns preserve empty strings
        // and negative latencies at level 2 while returning NULL at level 3.
        let dir = std::env::temp_dir().join(format!(
            "tdb_voice_l2_sql_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = crate::engine::TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 84, || {
            let _l2 = ApplyLevelScope::enter(LEVEL_VOICE_TELEMETRY_NULLS - 1);
            let s = VoiceSession::from_json(&json::parse(&empty_str_sess_in).unwrap()).unwrap();
            let t_neg = VoiceTurn::from_json(&json::parse(&neg_lat_turn_in).unwrap()).unwrap();
            let t_empty = VoiceTurn::from_json(&json::parse(&empty_str_turn_in).unwrap()).unwrap();
            db.put_voice_session(s).unwrap();
            db.put_voice_turn(t_neg).unwrap();
            db.put_voice_turn(t_empty).unwrap();

            let qs = db
                .query("SELECT language, hangup_reason, snr_db FROM voice_sessions")
                .unwrap();
            assert_eq!(qs.rows.len(), 1);
            assert_eq!(qs.rows[0][0], JsonValue::String("".into()));
            assert_eq!(qs.rows[0][1], JsonValue::String("".into()));
            assert_eq!(qs.rows[0][2].as_f64(), Some(25.0));

            let qt = db
                .query("SELECT turn_id, speaker, emotion, vad_eou_ms, v2v_latency_ms FROM voice_turns ORDER BY turn_id ASC")
                .unwrap();
            assert_eq!(qt.rows.len(), 2);
            assert_eq!(qt.rows[0][0], JsonValue::String("vt_empty".into()));
            assert_eq!(qt.rows[0][1], JsonValue::String("USER".into()));
            assert_eq!(qt.rows[0][2], JsonValue::String("".into()));
            assert_eq!(qt.rows[1][0], JsonValue::String("vt_neg".into()));
            assert_eq!(qt.rows[1][3].as_f64(), Some(-5.0));
            assert_eq!(qt.rows[1][4].as_f64(), Some(-9.0));
        });
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
