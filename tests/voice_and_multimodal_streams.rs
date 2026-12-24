//! End-to-End Integration Test for Voice AI Telemetry & Streaming Multimodal Data:
//! 1. Real-time Voice Sessions & Turn Latency Waterfalls (VAD -> STT -> LLM TTFT -> TTS TTFB -> V2V)
//! 2. Barge-In / False Interruption / Unspoken Context Tail / Dead-Air / QoS Diagnostics (`ANALYZE VOICE`)
//! 3. Streaming PCM16 Audio `MediaTrack` with Pure-Rust DSP/VAD, 0-byte `SILENCE_DTX`, `PCM16_DELTA_DTX`
//!    compression, exact BLAKE3 chunk dedup, and millisecond-exact playable `.wav` slicing (Rust + HTTP)
//! 4. Streaming Screen/Video `MediaTrack` with 64-bit perceptual `dHash64`, 0-byte BLAKE3 static-frame dedup,
//!    and lossless `FRAME_XOR_DELTA` compression + bit-exact reconstruction
//! 5. Cross-Modal `SYNC MULTIMODAL`, Unified `SHOW TIMELINE`, SQL JOIN/Window/COUNT_IF analytics,
//!    CDC Triggers on `voice_turns`, Crash-Safe WAL Reopen, and GDPR `DELETE USER` cleanup!

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::multimodal::{
    ChunkEncoding, ComputerAction, ComputerActionType, MediaTrack, VoicePipelineArch, VoiceSession,
    VoiceSpeaker, VoiceTurn, WordTimestamp,
};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanId, SpanKind, TraceId, TrajectDb};

fn synth_pcm16_tone(sample_rate_hz: u32, duration_ms: u64, freq_hz: f64, amp: f64) -> Vec<u8> {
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

fn http_get_raw(addr: &str, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw[split + 4..].to_vec())
}

#[test]
fn test_voice_telemetry_and_multimodal_media_streams_e2e() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_voice_mm_test_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);

    let mut cfg = DbConfig::new(&dir);
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).expect("open db");
    let tid = TraceId::new_random();
    let base_ns = 1_740_000_000_000_000_000u64;

    // 1. Declarative CDC Trigger on voice barge-in events!
    db.query("CREATE TRIGGER bargein_alert ON voice_turns WHEN interrupted = true NOTIFY voice_ops")
        .expect("create voice trigger");

    // 2. Anchor span + Voice Session (WebRTC/LiveKit Cascaded Pipeline)
    let span_id = SpanId::new_random();
    db.ingest_span(Span {
        trace_id: tid,
        span_id,
        user_id: "voice_user_1".into(),
        conversation_id: "conv_voice_01".into(),
        agent_name: "SupportVoiceAgent".into(),
        kind: SpanKind::Llm,
        name: "voice_llm_reply".into(),
        model: "claude-4-sonnet".into(),
        start_ns: base_ns + 1_100_000_000,
        end_ns: base_ns + 1_950_000_000,
        input_tokens: 900,
        output_tokens: 120,
        cost_usd: 0.008,
        ..Span::default()
    })
    .expect("ingest anchor span");

    let mut sess_attrs = BTreeMap::new();
    sess_attrs.insert("region".into(), JsonValue::String("us-east-1".into()));
    db.put_voice_session(VoiceSession {
        session_id: "call_livekit_42".into(),
        trace_id: tid,
        conversation_id: "conv_voice_01".into(),
        user_id: "voice_user_1".into(),
        transport: "livekit".into(),
        direction: "inbound".into(),
        pipeline_arch: VoicePipelineArch::Cascaded,
        codec: "pcm16".into(),
        sample_rate_hz: 16_000,
        channels: 1,
        stt_provider: "deepgram-nova-3".into(),
        llm_model: "claude-4-sonnet".into(),
        tts_provider: "cartesia-sonic-2".into(),
        voice_id: "sonic-warm-en".into(),
        language: "en-US".into(),
        start_ns: base_ns,
        end_ns: base_ns + 8_000_000_000,
        duration_ms: 8_000,
        user_talk_ms: 2_500,
        agent_talk_ms: 3_500,
        overlap_ms: 420,
        longest_dead_air_ms: 0,
        packet_loss_pct: 0.4,
        jitter_ms: 14.0,
        rtt_ms: 48.0,
        mos_score: Some(4.2),
        snr_db: 22.0,
        hangup_reason: "user_hangup".into(),
        total_cost_usd: 0.045,
        attributes: sess_attrs,
    })
    .expect("put voice session");

    // 3. Streaming Audio Track (PCM16 16kHz mono): 60% silence + speech + repeated chime!
    db.create_media_track(MediaTrack {
        track_id: "trk_call42_audio".into(),
        trace_id: tid,
        session_id: "call_livekit_42".into(),
        user_id: "voice_user_1".into(),
        track_name: "mixed_audio".into(),
        modality: "AUDIO".into(),
        codec: "pcm16".into(),
        sample_rate_hz: Some(16_000),
        channels: Some(1),
        width: None,
        height: None,
        fps: None,
        start_ns: base_ns,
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
    .expect("create audio track");

    let silence_1s = vec![0u8; 32_000]; // 1000ms at 16kHz * 2B
    let speech_1s = synth_pcm16_tone(16_000, 1000, 440.0, 0.5);
    let chime_1s = synth_pcm16_tone(16_000, 1000, 880.0, 0.35);

    let c0 = db
        .append_media_chunk("trk_call42_audio", 0, 1000, &silence_1s, None, None)
        .unwrap();
    let c1 = db
        .append_media_chunk(
            "trk_call42_audio",
            1000,
            2000,
            &speech_1s,
            Some("Cancel order 9981 for alice@example.com"),
            None,
        )
        .unwrap();
    let c2 = db
        .append_media_chunk("trk_call42_audio", 2000, 3000, &silence_1s, None, None)
        .unwrap();
    let c3 = db
        .append_media_chunk("trk_call42_audio", 3000, 4000, &chime_1s, None, None)
        .unwrap();
    let c4 = db
        .append_media_chunk("trk_call42_audio", 4000, 5000, &chime_1s, None, None)
        .unwrap(); // identical audio chunk -> BLAKE3 deduplicated (0 newly stored bytes)!
    let c5 = db
        .append_media_chunk("trk_call42_audio", 5000, 6000, &silence_1s, None, None)
        .unwrap();

    assert_eq!(c0.encoding, ChunkEncoding::SilenceDtx);
    assert_eq!(c0.stored_bytes, 0);
    assert!(c0.is_silence);
    assert_eq!(c1.encoding, ChunkEncoding::Pcm16DeltaDtx);
    assert!(!c1.is_silence);
    assert!(c1.rms_dbfs.unwrap() > -12.0);
    assert!(c1.transcript.contains("[REDACTED_EMAIL]"));
    assert_eq!(c2.encoding, ChunkEncoding::SilenceDtx);
    assert_eq!(c3.encoding, ChunkEncoding::Pcm16DeltaDtx);
    assert!(c4.deduplicated && c4.stored_bytes == 0);
    assert_eq!(c5.encoding, ChunkEncoding::SilenceDtx);

    let audio_trk = db.get_media_track("trk_call42_audio").unwrap();
    assert_eq!(audio_trk.chunks.len(), 6);
    assert_eq!(audio_trk.silence_chunks, 3);
    assert_eq!(audio_trk.dedup_chunks, 1);
    assert!(
        audio_trk.compression_ratio() > 6.0,
        "expected >6x audio stream compression (silence DTX + PCM16 delta + dedup), got {:.2}x (raw={}, stored={})",
        audio_trk.compression_ratio(),
        audio_trk.raw_bytes_total,
        audio_trk.stored_bytes_total
    );

    // Millisecond-exact WAV slicing spanning silence (750..1000ms) + speech (1000..2000ms) + silence (2000..2250ms)!
    let wav = db
        .slice_media_track_wav("trk_call42_audio", 750, 2250)
        .expect("slice wav");
    assert_eq!(&wav[0..4], b"RIFF");
    assert_eq!(&wav[8..12], b"WAVE");
    assert_eq!(&wav[36..40], b"data");
    // 1500ms at 16kHz * 2B = 48,000 PCM bytes + 44 header
    assert_eq!(wav.len(), 44 + 48_000);
    // First 250ms (8,000 bytes) must be pure silence zeros!
    assert!(wav[44..44 + 8000].iter().all(|&b| b == 0));
    // Middle 1000ms (32,000 bytes) must contain non-zero speech waveform!
    assert!(wav[44 + 8000..44 + 40_000].iter().any(|&b| b != 0));
    // Trailing 250ms (8,000 bytes) must be pure silence zeros!
    assert!(wav[44 + 40_000..].iter().all(|&b| b == 0));

    // 4. Streaming Desktop Screen Video Track (BLAKE3 exact frame dedup + lossless XOR keyframe-delta!)
    db.create_media_track(MediaTrack {
        track_id: "trk_call42_screen".into(),
        trace_id: tid,
        session_id: "call_livekit_42".into(),
        user_id: "voice_user_1".into(),
        track_name: "agent_screen".into(),
        modality: "SCREEN".into(),
        codec: "rgb24".into(),
        sample_rate_hz: None,
        channels: None,
        width: Some(64),
        height: Some(64),
        fps: Some(1.0),
        start_ns: base_ns,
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
    .expect("create screen track");

    let mut frame0 = vec![0u8; 64 * 64 * 3];
    for y in 0..64u32 {
        for x in 0..64u32 {
            let off = ((y * 64 + x) * 3) as usize;
            frame0[off] = (x * 4) as u8;
            frame0[off + 1] = (y * 4) as u8;
            frame0[off + 2] = 90;
        }
    }
    let frame1 = frame0.clone(); // identical static screen -> 0 stored bytes!
    let mut frame2 = frame0.clone(); // tiny 4x4 button hover -> XOR keyframe-delta!
    for y in 20..24u32 {
        for x in 30..34u32 {
            let off = ((y * 64 + x) * 3) as usize;
            frame2[off] = 250;
            frame2[off + 1] = 200;
            frame2[off + 2] = 40;
        }
    }

    let f0 = db
        .append_media_chunk("trk_call42_screen", 0, 1000, &frame0, None, None)
        .unwrap();
    let f1 = db
        .append_media_chunk("trk_call42_screen", 1000, 2000, &frame1, None, None)
        .unwrap();
    let f2 = db
        .append_media_chunk(
            "trk_call42_screen",
            2000,
            3000,
            &frame2,
            Some("Cancel Order button hovered"),
            None,
        )
        .unwrap();

    assert!(f0.is_keyframe && f0.dhash64.is_some());
    assert!(f1.deduplicated && f1.stored_bytes == 0);
    assert_eq!(f2.encoding, ChunkEncoding::FrameXorDelta);
    assert!(!f2.is_keyframe && f2.keyframe_hash == Some(f0.blob_hash));
    assert!(f2.stored_bytes * 10 < f2.raw_bytes);

    // Slice frames [1000..2500ms] -> verify BIT-EXACT lossless reconstruction of both static & XOR-delta frames!
    let (_, sliced_frames) = db
        .slice_media_track_raw("trk_call42_screen", 1000, 2500)
        .unwrap();
    assert_eq!(sliced_frames.len(), 2);
    assert_eq!(sliced_frames[0].1, frame1);
    assert_eq!(sliced_frames[1].1, frame2);

    // 5. Voice Turns (User turn + Interrupted Agent turn with latency bottleneck + dead air!)
    let mut t_user = VoiceTurn {
        turn_id: "vt_u1".into(),
        session_id: "call_livekit_42".into(),
        trace_id: tid,
        span_id: Some(span_id),
        user_id: "voice_user_1".into(),
        turn_index: 1,
        speaker: VoiceSpeaker::User,
        speech_start_ns: base_ns + 1_000_000_000,
        speech_end_ns: base_ns + 2_000_000_000,
        spoken_text: "Cancel order 9981 email alice@example.com".into(),
        asr_confidence: 0.94,
        emotion: "frustrated".into(),
        sentiment_score: -0.6,
        audio_track_id: Some("trk_call42_audio".into()),
        audio_start_ms: Some(1000),
        audio_end_ms: Some(2000),
        words: vec![
            WordTimestamp {
                word: "Cancel".into(),
                start_ms: 1020,
                end_ms: 1320,
                confidence: 0.98,
                speaker_id: "spk_user".into(),
            },
            WordTimestamp {
                word: "order".into(),
                start_ms: 1340,
                end_ms: 1580,
                confidence: 0.95,
                speaker_id: "spk_user".into(),
            },
        ],
        ..VoiceTurn::default()
    };
    t_user
        .attributes
        .insert("channel".into(), JsonValue::String("mobile_app".into()));
    let saved_u = db.put_voice_turn(t_user).expect("put user turn");
    assert!(saved_u.spoken_text.contains("[REDACTED_EMAIL]"));

    let t_agent = VoiceTurn {
        turn_id: "vt_a1".into(),
        session_id: "call_livekit_42".into(),
        trace_id: tid,
        span_id: Some(span_id),
        user_id: "voice_user_1".into(),
        turn_index: 2,
        speaker: VoiceSpeaker::Agent,
        speech_start_ns: base_ns + 5_500_000_000, // 3.5s dead air after user ended at 2.0s!
        speech_end_ns: base_ns + 2_000_000_000,
        eou_detected_ns: Some(base_ns + 2_250_000_000), // 250ms VAD
        stt_final_ns: Some(base_ns + 2_420_000_000),    // 170ms STT
        llm_first_token_ns: Some(base_ns + 3_320_000_000), // 900ms LLM TTFT bottleneck!
        tts_first_audio_ns: Some(base_ns + 3_500_000_000), // 180ms TTS -> 1500ms V2V!
        playback_end_ns: Some(base_ns + 7_000_000_000),
        interrupted: true,
        false_interruption: false,
        interrupted_at_ms: Some(6100),
        overlap_ms: 420,
        spoken_text: "I see order 9981".into(),
        generated_text: "I see order 9981 and I have canceled it immediately and issued a full refund back to your original payment method.".into(),
        emotion: "calm".into(),
        sentiment_score: 0.4,
        audio_track_id: Some("trk_call42_audio".into()),
        audio_start_ms: Some(3000),
        audio_end_ms: Some(5000),
        ..VoiceTurn::default()
    };
    db.put_voice_turn(t_agent).expect("put agent turn");

    // Verify CDC trigger fired on interrupted voice turn!
    let listened = db.query("LISTEN voice_ops").expect("listen voice_ops");
    assert_eq!(listened.rows.len(), 1);
    assert_eq!(listened.rows[0][2].as_str(), Some("voice_ops"));

    // Add a linked Computer-Use GUI click at t=2100ms
    db.put_computer_action(ComputerAction {
        action_id: "act_cancel_click".into(),
        trace_id: tid,
        span_id: Some(span_id),
        user_id: "voice_user_1".into(),
        step_index: 2,
        timestamp_ns: base_ns + 2_100_000_000,
        action_type: ComputerActionType::Click,
        x: Some(32),
        y: Some(22),
        end_x: None,
        end_y: None,
        button: "left".into(),
        text_input: String::new(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: "#cancel-order-btn".into(),
        app_name: "AdminPortal".into(),
        window_title: "Orders".into(),
        url: "https://admin.example/orders/9981".into(),
        viewport_w: Some(1280),
        viewport_h: Some(720),
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 14.0,
        succeeded: true,
        attributes: BTreeMap::new(),
    })
    .expect("put click");

    // 6. ATQL `ANALYZE VOICE`, `SYNC MULTIMODAL`, `SHOW TIMELINE`, & Rich SQL over voice/media tables!
    let r_diag = db
        .query("ANALYZE VOICE 'call_livekit_42'")
        .expect("analyze voice");
    assert_eq!(r_diag.rows.len(), 1);
    assert_eq!(r_diag.rows[0][3].as_str(), Some("LLM_TTFT"));
    assert!((r_diag.rows[0][2].as_f64().unwrap() - 1500.0).abs() < 1.0);
    let anomalies = r_diag.rows[0][8].as_str().unwrap();
    assert!(anomalies.contains("HIGH_V2V_LATENCY"));
    assert!(anomalies.contains("DEAD_AIR_DETECTED"));
    assert!(anomalies.contains("UNSPOKEN_CONTEXT_DESYNC"));

    let sync_sql = format!("SYNC MULTIMODAL '{}' FROM 1000 TO 2500", tid.to_hex());
    let r_sync = db.query(&sync_sql).expect("sync multimodal");
    assert!(
        r_sync.rows.len() >= 4,
        "expected spans + voice turn + audio/screen track chunks + click in [1000..2500ms], got {}",
        r_sync.rows.len()
    );
    let mods: Vec<String> = r_sync
        .rows
        .iter()
        .map(|r| r[2].as_str().unwrap_or("").to_string())
        .collect();
    assert!(mods.contains(&"VOICE_TURN".to_string()));
    assert!(mods.contains(&"COMPUTER_USE".to_string()));
    assert!(mods.iter().any(|m| m.starts_with("TRACK:")));

    let tl = db.get_multimodal_timeline(&tid).expect("timeline");
    assert!(tl.iter().any(|e| e.category == "VOICE_TURN"));
    assert!(tl.iter().any(|e| e.category == "MEDIA_STREAM"));
    assert!(tl.iter().any(|e| e.category == "COMPUTER_USE"));
    assert!(tl.iter().any(|e| e.category == "SPAN"));

    // SQL JOIN between `voice_turns` and `voice_sessions` + ClickHouse `COUNT_IF` + `attributes->'region'`!
    let r_join = db
        .query(
            "SELECT s.tts_provider, s.attributes->'region' AS region, \
             COUNT(*) AS turns, COUNT_IF(t.interrupted = true) AS barge_ins, \
             MAX(t.v2v_latency_ms) AS max_v2v, SUM(t.unspoken_tail_chars) AS cut_chars \
             FROM voice_turns t INNER JOIN voice_sessions s ON t.session_id = s.session_id \
             GROUP BY s.tts_provider, s.attributes->'region'",
        )
        .expect("join voice_turns + voice_sessions");
    assert_eq!(r_join.rows.len(), 1);
    assert_eq!(r_join.rows[0][0].as_str(), Some("cartesia-sonic-2"));
    assert_eq!(r_join.rows[0][1].as_str(), Some("us-east-1"));
    assert_eq!(r_join.rows[0][2].as_i64(), Some(2));
    assert_eq!(r_join.rows[0][3].as_i64(), Some(1));
    assert!((r_join.rows[0][4].as_f64().unwrap() - 1500.0).abs() < 1.0);
    assert!(r_join.rows[0][5].as_i64().unwrap() > 80);

    // SQL over `media_tracks`
    let r_tracks = db
        .query("SELECT track_id, modality, compression_ratio, silence_chunks, delta_chunks FROM media_tracks ORDER BY track_id ASC")
        .expect("select media_tracks");
    assert_eq!(r_tracks.rows.len(), 2);

    // 7. Live HTTP playable `.wav` slicing endpoint + `/api/v1/voice/analyze`!
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let addr = srv.addr.clone();
    let (status, wav_http) = http_get_raw(
        &addr,
        "/api/v1/media/tracks/trk_call42_audio/slice?start_ms=1000&end_ms=2000&format=wav",
    );
    assert_eq!(status, 200);
    assert_eq!(&wav_http[0..4], b"RIFF");
    assert_eq!(wav_http.len(), 44 + 32_000);

    let (astatus, abody) = http_get_raw(&addr, "/api/v1/voice/analyze/call_livekit_42");
    assert_eq!(astatus, 200);
    assert!(String::from_utf8_lossy(&abody).contains("LLM_TTFT"));
    srv.stop();

    // 8. Crash-safe WAL + LSM reopen verification!
    db.flush().unwrap();
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
    assert_eq!(reopened.list_voice_sessions().unwrap().len(), 1);
    assert_eq!(reopened.list_voice_turns(Some("call_livekit_42")).unwrap().len(), 2);
    assert_eq!(reopened.list_media_tracks().unwrap().len(), 2);
    let wav_after = reopened
        .slice_media_track_wav("trk_call42_audio", 1000, 2000)
        .unwrap();
    assert_eq!(wav_after, wav_http);

    assert_eq!(reopened.get_media_blob(f0.blob_hash).unwrap(), frame0);
    // 9. GDPR `DELETE USER` purges voice sessions, turns, and media tracks too!
    reopened
        .query("DELETE USER 'voice_user_1'")
        .expect("gdpr delete user");
    assert_eq!(reopened.list_voice_sessions().unwrap().len(), 0);
    assert_eq!(reopened.list_voice_turns(None).unwrap().len(), 0);
    assert_eq!(reopened.list_media_tracks().unwrap().len(), 0);
    reopened.vacuum().unwrap();
    assert!(reopened.read_multimodal_blob(f0.blob_hash).is_err());
    assert!(reopened.read_multimodal_blob(f2.blob_hash).is_err());
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_non_superuser_voice_turn_batch_auth_scales_with_session_count() {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::time::Instant;
    use trajectdb::codec::json::JsonValue;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    use trajectdb::storage::wal::SyncMode;

    let dir = std::env::temp_dir().join(format!(
        "trajectdb_voice_auth_scale_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);

    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.wal_sync_mode = SyncMode::Buffered;
    let db = TrajectDb::open(cfg).expect("open db");

    db.create_role(RoleDef {
        role_name: "voice_super".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key_voice_super".into()),
        created_ns: now_unix_nanos(),
    })
    .expect("create super role");

    db.create_role(RoleDef {
        role_name: "voice_tenant_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from([
            "voice_sessions".into(),
            "voice_turns".into(),
            "media_tracks".into(),
        ]),
        api_key: Some("key_voice_a".into()),
        created_ns: now_unix_nanos(),
    })
    .expect("create role");
    for tbl in ["voice_sessions", "voice_turns", "media_tracks"] {
        db.create_policy(RlsPolicy {
            policy_name: format!("rls_a_{tbl}"),
            table_name: tbl.into(),
            role_name: "voice_tenant_a".into(),
            filter_column: "user_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .expect("create rls");
    }

    // Seed 2,000 voice sessions across two tenants.
    let mut tenant_a_traces = Vec::with_capacity(200);
    for i in 0..2000usize {
        let tid = TraceId::new_random();
        let is_a = i < 1000;
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "user_id".into(),
            JsonValue::String(if is_a { "tenant_a" } else { "tenant_b" }.into()),
        );
        let sess = VoiceSession {
            session_id: if is_a {
                format!("sess_a_{i}")
            } else {
                format!("sess_b_{}", i - 1000)
            },
            trace_id: tid,
            user_id: if is_a { "tenant_a" } else { "tenant_b" }.into(),
            attributes: attrs,
            ..VoiceSession::default()
        };
        if is_a && i < 200 {
            tenant_a_traces.push((sess.session_id.clone(), tid.to_hex()));
        }
        db.put_voice_session(sess).expect("seed voice session");
    }

    let post_as = |path: &str, api_key: &str, body: Vec<u8>| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "application/json".into());
        headers.insert("x-api-key".into(), api_key.into());
        handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: path.into(),
                query: String::new(),
                headers,
                body,
            },
        )
    };

    // Positive control 1: cross-tenant turn write targeting tenant_b's session is rejected (403).
    let cross_turn = format!(
        r#"{{"turn_id":"t_cross","session_id":"sess_b_0","trace_id":"{}","user_id":"tenant_a","speaker":"user","spoken_text":"hi"}}"#,
        TraceId::new_random().to_hex()
    );
    let r_cross_turn = post_as("/api/v1/voice/turns", "key_voice_a", cross_turn.into_bytes());
    assert_eq!(
        r_cross_turn.status, 403,
        "cross-tenant voice turn targeting another tenant's session must return 403: {}",
        String::from_utf8_lossy(&r_cross_turn.body)
    );

    // Positive control 2: cross-tenant session overwrite targeting tenant_b's session is rejected (403).
    let cross_sess = format!(
        r#"{{"session_id":"sess_b_0","trace_id":"{}","user_id":"tenant_a"}}"#,
        TraceId::new_random().to_hex()
    );
    let r_cross_sess = post_as(
        "/api/v1/voice/sessions",
        "key_voice_a",
        cross_sess.into_bytes(),
    );
    assert_eq!(
        r_cross_sess.status, 403,
        "cross-tenant voice session overwrite must return 403: {}",
        String::from_utf8_lossy(&r_cross_sess.body)
    );

    // Repro: batch of 400 turns across 200 distinct tenant_a sessions with 2,000 sessions stored.
    // Compare non-superuser write time against superuser control (eliminating disk fsync noise):
    // O(sessions) scanning decodes 800,000 sessions (>5s); O(1) indexed lookup matches superuser (<500ms).
    let build_batch = |prefix: &str| {
        let mut batch_items = Vec::with_capacity(400);
        for i in 0..400usize {
            let (ref sid, ref tid_hex) = tenant_a_traces[i % tenant_a_traces.len()];
            batch_items.push(format!(
                r#"{{"turn_id":"{prefix}_{i}","session_id":"{sid}","trace_id":"{tid_hex}","user_id":"tenant_a","speaker":"user","spoken_text":"ok"}}"#
            ));
        }
        format!("[{}]", batch_items.join(","))
    };

    let t_super_0 = Instant::now();
    let r_super = post_as(
        "/api/v1/voice/turns",
        "key_voice_super",
        build_batch("turn_super").into_bytes(),
    );
    let super_elapsed = t_super_0.elapsed();
    assert_eq!(
        r_super.status,
        201,
        "superuser control batch must succeed: {}",
        String::from_utf8_lossy(&r_super.body)
    );

    let t0 = Instant::now();
    let r_batch = post_as(
        "/api/v1/voice/turns",
        "key_voice_a",
        build_batch("turn_batch").into_bytes(),
    );
    let elapsed = t0.elapsed();
    assert_eq!(
        r_batch.status,
        201,
        "own-tenant voice turn batch must succeed: {}",
        String::from_utf8_lossy(&r_batch.body)
    );
    assert!(
        elapsed <= super_elapsed.saturating_mul(2) + std::time::Duration::from_millis(250),
        "non-superuser 400-turn batch over 2,000 sessions took {:?} vs superuser {:?} (expected near-superuser parity with O(1) session authorization)",
        elapsed,
        super_elapsed
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
