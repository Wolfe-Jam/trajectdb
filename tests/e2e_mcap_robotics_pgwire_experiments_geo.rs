//! End-to-end regressions for:
//! 1. MCAP v0 spec opcodes (`DataEnd = 0x0F`, `AttachmentIndex = 0x0A`) with summary sections.
//! 2. MCAP `"lz4"` chunks encoded with linked-block LZ4 frames (`B.Indep = 0`).
//! 3. Robotics `SensorFrame` ingest preserving `null`/NaN joint alignment and `ee_pose` values.
//! 4. PGwire `RowDescription` + `DataRow` framing for `ANALYZE`, `DETECT CHANGEPOINTS`, and `CLUSTER`.
//! 5. Experiments Pareto and `DIFF` handling ungraded experiments without fabricating `mean_score = 0.0`.
//! 6. Geo-residency write gate resolving trace tenant from durable storage after restart.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::cluster::apply_level::{
    APPLY_LEVEL_MAX, ApplyLevelScope, LEVEL_GEO_TRACE_TENANT_STORAGE_LOOKUP,
    LEVEL_MCAP_SPEC_DECODE, LEVEL_RL_SIGNAL_TENANT_SCOPE_FILTER,
    LEVEL_SENSOR_FRAME_NULL_ALIGNMENT,
};
use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::AuthenticatedPrincipal;
use trajectdb::ingest::mcap::{
    McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter, crc32_ieee, read_mcap,
    read_mcap_strict,
};
use trajectdb::memory::MemoryRecord;
use trajectdb::model::eval::{EvalScore, Experiment, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::robotics::SensorFrame;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::server::routes::{handle_request, handle_request_with_principal};
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "tdb_mcap_misc_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// MCAP & LZ4 Frame binary builders (per official MCAP v0 & LZ4 Frame v1.6.4)
// ============================================================================

const SPEC_MCAP_MAGIC: &[u8; 8] = b"\x89MCAP0\r\n";
const SPEC_OP_HEADER: u8 = 0x01;
const SPEC_OP_FOOTER: u8 = 0x02;
const SPEC_OP_SCHEMA: u8 = 0x03;
const SPEC_OP_CHANNEL: u8 = 0x04;
const SPEC_OP_MESSAGE: u8 = 0x05;
const SPEC_OP_CHUNK: u8 = 0x06;
const SPEC_OP_ATTACHMENT_INDEX: u8 = 0x0A;
const SPEC_OP_STATISTICS: u8 = 0x0B;
const SPEC_OP_DATA_END: u8 = 0x0F;

fn push_mcap_str(dst: &mut Vec<u8>, s: &str) {
    dst.extend_from_slice(&(s.len() as u32).to_le_bytes());
    dst.extend_from_slice(s.as_bytes());
}

fn push_mcap_rec(dst: &mut Vec<u8>, op: u8, body: &[u8]) {
    dst.push(op);
    dst.extend_from_slice(&(body.len() as u64).to_le_bytes());
    dst.extend_from_slice(body);
}

fn build_spec_schema_body(id: u16, name: &str, encoding: &str, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&id.to_le_bytes());
    push_mcap_str(&mut b, name);
    push_mcap_str(&mut b, encoding);
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(data);
    b
}

fn build_spec_channel_body(id: u16, schema_id: u16, topic: &str, encoding: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&schema_id.to_le_bytes());
    push_mcap_str(&mut b, topic);
    push_mcap_str(&mut b, encoding);
    b.extend_from_slice(&0u32.to_le_bytes()); // empty metadata map
    b
}

fn build_spec_message_body(
    channel_id: u16,
    seq: u32,
    log_time: u64,
    publish_time: u64,
    data: &[u8],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&channel_id.to_le_bytes());
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&log_time.to_le_bytes());
    b.extend_from_slice(&publish_time.to_le_bytes());
    b.extend_from_slice(data);
    b
}

fn build_spec_statistics_body(
    msg_count: u64,
    schema_count: u16,
    channel_count: u32,
    chunk_count: u32,
    start_t: u64,
    end_t: u64,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&msg_count.to_le_bytes());
    b.extend_from_slice(&schema_count.to_le_bytes());
    b.extend_from_slice(&channel_count.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // attachment_count
    b.extend_from_slice(&0u32.to_le_bytes()); // metadata_count
    b.extend_from_slice(&chunk_count.to_le_bytes());
    b.extend_from_slice(&start_t.to_le_bytes());
    b.extend_from_slice(&end_t.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // empty channel_message_counts
    b
}

fn xxh32_spec(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;

    let len = data.len();
    let mut i = 0usize;
    let mut h: u32;
    if len >= 16 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while i + 16 <= len {
            let k1 = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let k2 = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
            let k3 = u32::from_le_bytes([data[i + 8], data[i + 9], data[i + 10], data[i + 11]]);
            let k4 = u32::from_le_bytes([data[i + 12], data[i + 13], data[i + 14], data[i + 15]]);
            v1 = v1.wrapping_add(k1.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v2 = v2.wrapping_add(k2.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v3 = v3.wrapping_add(k3.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v4 = v4.wrapping_add(k4.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            i += 16;
        }
        h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        h = seed.wrapping_add(P5);
    }
    h = h.wrapping_add(len as u32);
    while i + 4 <= len {
        let k = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        h = h.wrapping_add(k.wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4);
        i += 4;
    }
    while i < len {
        h = h
            .wrapping_add((data[i] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        i += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^= h >> 16;
    h
}

/// Encode a 2-block standard LZ4 Frame with linked blocks (`B.Indep = 0`, `C.Size = 1`,
/// `C.Checksum = 1`, `BD = 0x40` 64 KiB max block) where block 2 copies a cross-block match
/// from block 1 so only a true linked-block LZ4 frame decoder can reconstruct `block1 || block2`.
fn build_linked_block_lz4_frame(block1: &[u8], cross_offset: u16, match_len: usize, tail: &[u8]) -> Vec<u8> {
    let mut expected = block1.to_vec();
    let start = expected.len() - (cross_offset as usize);
    for idx in 0..match_len {
        let b = expected[start + idx];
        expected.push(b);
    }
    expected.extend_from_slice(tail);

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x04, 0x22, 0x4D, 0x18]); // LZ4 frame magic
    // FLG = 0x4C: version=01, B.Indep=0 (linked!), B.Checksum=0, C.Size=1, C.Checksum=1
    let mut desc = [0u8; 10];
    desc[0] = 0x4C;
    desc[1] = 0x40; // 64 KiB max block size (python-lz4 default)
    desc[2..10].copy_from_slice(&(expected.len() as u64).to_le_bytes());
    let hc = ((xxh32_spec(&desc, 0) >> 8) & 0xFF) as u8;
    frame.extend_from_slice(&desc);
    frame.push(hc);

    // Block 1: uncompressed block containing `block1`
    let b1_hdr = (block1.len() as u32) | 0x8000_0000;
    frame.extend_from_slice(&b1_hdr.to_le_bytes());
    frame.extend_from_slice(block1);

    // Block 2: compressed raw LZ4 block with 0 literals + match referencing block 1 + final literals
    let mut b2 = Vec::new();
    let ml_code = match_len - 4;
    let tok1 = (ml_code.min(15)) as u8;
    b2.push(tok1);
    b2.extend_from_slice(&cross_offset.to_le_bytes());
    if ml_code >= 15 {
        let mut rem = ml_code - 15;
        while rem >= 255 {
            b2.push(255);
            rem -= 255;
        }
        b2.push(rem as u8);
    }
    // Trailing literals sequence
    let lit_len = tail.len();
    let tok2 = ((lit_len.min(15)) as u8) << 4;
    b2.push(tok2);
    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            b2.push(255);
            rem -= 255;
        }
        b2.push(rem as u8);
    }
    b2.extend_from_slice(tail);

    frame.extend_from_slice(&(b2.len() as u32).to_le_bytes());
    frame.extend_from_slice(&b2);

    // EndMark + Content Checksum
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&xxh32_spec(&expected, 0).to_le_bytes());
    frame
}

// ============================================================================
// Test 1: MCAP DataEnd (0x0F) & AttachmentIndex (0x0A) spec opcodes
// ============================================================================

#[test]
fn mcap_spec_opcodes_data_end_and_attachment_index() {
    // Build an official MCAP v0 file using spec opcodes: DataEnd = 0x0F, AttachmentIndex = 0x0A,
    // with a non-empty summary section and exact CRCs.
    let mut buf = Vec::new();
    buf.extend_from_slice(SPEC_MCAP_MAGIC);

    let mut hdr = Vec::new();
    push_mcap_str(&mut hdr, "ros2");
    push_mcap_str(&mut hdr, "official-mcap-spec");
    push_mcap_rec(&mut buf, SPEC_OP_HEADER, &hdr);

    let schema_body = build_spec_schema_body(1, "sensor_msgs/Imu", "jsonschema", b"{}");
    let chan_body = build_spec_channel_body(1, 1, "/imu/data", "json");
    let msg_body = build_spec_message_body(
        1,
        0,
        1_000_000_000,
        1_000_000_000,
        br#"{"accel_z":9.81,"ttc_sec":1.2}"#,
    );
    push_mcap_rec(&mut buf, SPEC_OP_SCHEMA, &schema_body);
    push_mcap_rec(&mut buf, SPEC_OP_CHANNEL, &chan_body);
    push_mcap_rec(&mut buf, SPEC_OP_MESSAGE, &msg_body);

    // Official DataEnd (0x0F) with IEEE CRC-32 of bytes before DataEnd
    let data_crc = crc32_ieee(&buf);
    push_mcap_rec(&mut buf, SPEC_OP_DATA_END, &data_crc.to_le_bytes());

    // Summary section starting immediately after DataEnd
    let summary_start = buf.len() as u64;
    push_mcap_rec(&mut buf, SPEC_OP_SCHEMA, &schema_body);
    push_mcap_rec(&mut buf, SPEC_OP_CHANNEL, &chan_body);
    // Include an official AttachmentIndex (0x0A) record (> 4 bytes body) inside Summary!
    let mut attach_idx = Vec::new();
    attach_idx.extend_from_slice(&0u64.to_le_bytes()); // offset
    attach_idx.extend_from_slice(&16u64.to_le_bytes()); // length
    attach_idx.extend_from_slice(&1_000_000_000u64.to_le_bytes()); // log_time
    attach_idx.extend_from_slice(&1_000_000_000u64.to_le_bytes()); // create_time
    attach_idx.extend_from_slice(&4u64.to_le_bytes()); // data_size
    push_mcap_str(&mut attach_idx, "calibration.yaml");
    push_mcap_str(&mut attach_idx, "application/yaml");
    push_mcap_rec(&mut buf, SPEC_OP_ATTACHMENT_INDEX, &attach_idx);

    let stats_body = build_spec_statistics_body(1, 1, 1, 0, 1_000_000_000, 1_000_000_000);
    push_mcap_rec(&mut buf, SPEC_OP_STATISTICS, &stats_body);

    // Footer (0x02) with summary_start and exact summary_crc
    buf.push(SPEC_OP_FOOTER);
    buf.extend_from_slice(&20u64.to_le_bytes());
    buf.extend_from_slice(&summary_start.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    let summary_crc = crc32_ieee(&buf[summary_start as usize..]);
    buf.extend_from_slice(&summary_crc.to_le_bytes());
    buf.extend_from_slice(SPEC_MCAP_MAGIC);

    // 1. Reader & strict reader must accept the spec-compliant file
    let ep = read_mcap(&buf).expect("read_mcap must accept spec 0x0F DataEnd + 0x0A AttachmentIndex");
    let ep_strict = read_mcap_strict(&buf)
        .expect("read_mcap_strict must accept spec 0x0F DataEnd + 0x0A AttachmentIndex");
    assert_eq!(ep, ep_strict);
    assert_eq!(ep.messages.len(), 1);
    assert_eq!(ep.topic_for_channel(1), Some("/imu/data"));
    assert_eq!(ep.footer.summary_start, summary_start);

    // 2. HTTP POST /api/v1/robotics/mcap must return 201 (not 500!)
    let dir = TempDir::new("mcap_opcodes");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/x-mcap".into());
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/robotics/mcap".into(),
            query: String::new(),
            headers,
            body: buf,
        },
    );
    assert_eq!(
        resp.status,
        201,
        "POST /api/v1/robotics/mcap failed: {}",
        String::from_utf8_lossy(&resp.body)
    );

    // 3. McapWriter must also emit official DataEnd (0x0F) immediately before summary_start
    let mut w = McapWriter::new(
        McapHeader::default(),
        McapWriteOptions {
            compression: McapCompression::None,
            use_chunks: false,
            chunk_target_bytes: 1024,
        },
    );
    let sid = w.add_schema("test", "raw", b"").unwrap();
    let cid = w.add_channel(sid, "/ch", "raw", BTreeMap::new()).unwrap();
    w.write_message(&McapMessage {
        channel_id: cid,
        sequence: 0,
        log_time: 100,
        publish_time: 100,
        data: b"ok".to_vec(),
    })
    .unwrap();
    let written = w.finish().unwrap();
    let parsed = read_mcap_strict(&written).unwrap();
    assert!(parsed.footer.summary_start >= 13);
    // DataEnd record is 1 byte opcode + 8 byte len(=4) + 4 byte crc = 13 bytes right before summary_start
    let data_end_off = (parsed.footer.summary_start as usize) - 13;
    assert_eq!(
        written[data_end_off], SPEC_OP_DATA_END,
        "McapWriter must emit official 0x0F DataEnd opcode"
    );
}

// ============================================================================
// Test 2: MCAP chunk with standard linked-block LZ4 frame (B.Indep = 0)
// ============================================================================

#[test]
fn mcap_linked_block_lz4_chunk_decoding() {
    // Build raw chunk inner records: Schema + Channel + 2 Messages sharing a repeated 24-byte payload
    // so Block 2 references Block 1 across the LZ4 block boundary.
    let shared_payload = br#"{"sensor":"lidar","v":42}"#;
    let schema_body = build_spec_schema_body(1, "sensor_msgs/Lidar", "jsonschema", b"{}");
    let chan_body = build_spec_channel_body(1, 1, "/lidar/points", "json");
    let msg1_body = build_spec_message_body(1, 0, 1_000_000_000, 1_000_000_000, shared_payload);
    let msg2_prefix = build_spec_message_body(1, 1, 1_050_000_000, 1_050_000_000, b"");

    let mut block1 = Vec::new();
    push_mcap_rec(&mut block1, SPEC_OP_SCHEMA, &schema_body);
    push_mcap_rec(&mut block1, SPEC_OP_CHANNEL, &chan_body);
    push_mcap_rec(&mut block1, SPEC_OP_MESSAGE, &msg1_body);
    // Place the record header + fixed 22-byte message header of msg2 at the end of block1
    let msg2_len = (msg2_prefix.len() + shared_payload.len()) as u64;
    block1.push(SPEC_OP_MESSAGE);
    block1.extend_from_slice(&msg2_len.to_le_bytes());
    block1.extend_from_slice(&msg2_prefix);

    // Offset from end of block1 back to msg1's `shared_payload` inside block1:
    // distance = 1 (op) + 8 (len) + 22 (msg2_prefix) + shared_payload.len()
    let cross_offset = (1 + 8 + msg2_prefix.len() + shared_payload.len()) as u16;
    // Append a 3rd message as final literals so block 2 also exercises trailing literals.
    let msg3_body = build_spec_message_body(1, 2, 1_100_000_000, 1_100_000_000, br#"{"ok":1}"#);
    let mut tail_rec = Vec::new();
    push_mcap_rec(&mut tail_rec, SPEC_OP_MESSAGE, &msg3_body);

    let mut raw_chunk = block1.clone();
    raw_chunk.extend_from_slice(shared_payload);
    raw_chunk.extend_from_slice(&tail_rec);

    let lz4_linked = build_linked_block_lz4_frame(
        &block1,
        cross_offset,
        shared_payload.len(),
        &tail_rec,
    );
    // Confirm B.Indep bit (0x20) is 0
    assert_eq!(lz4_linked[4] & 0x20, 0);

    // Wrap into an official MCAP Chunk (0x06) with compression="lz4"
    let mut buf = Vec::new();
    buf.extend_from_slice(SPEC_MCAP_MAGIC);
    let mut hdr = Vec::new();
    push_mcap_str(&mut hdr, "ros2");
    push_mcap_str(&mut hdr, "py-mcap-lz4-linked");
    push_mcap_rec(&mut buf, SPEC_OP_HEADER, &hdr);

    let mut chunk_body = Vec::new();
    chunk_body.extend_from_slice(&1_000_000_000u64.to_le_bytes()); // start_time
    chunk_body.extend_from_slice(&1_100_000_000u64.to_le_bytes()); // end_time
    chunk_body.extend_from_slice(&(raw_chunk.len() as u64).to_le_bytes());
    chunk_body.extend_from_slice(&crc32_ieee(&raw_chunk).to_le_bytes());
    push_mcap_str(&mut chunk_body, "lz4");
    chunk_body.extend_from_slice(&(lz4_linked.len() as u64).to_le_bytes());
    chunk_body.extend_from_slice(&lz4_linked);
    push_mcap_rec(&mut buf, SPEC_OP_CHUNK, &chunk_body);

    let data_crc = crc32_ieee(&buf);
    push_mcap_rec(&mut buf, SPEC_OP_DATA_END, &data_crc.to_le_bytes());
    let summary_start = buf.len() as u64;
    push_mcap_rec(&mut buf, SPEC_OP_SCHEMA, &schema_body);
    push_mcap_rec(&mut buf, SPEC_OP_CHANNEL, &chan_body);
    let stats_body = build_spec_statistics_body(3, 1, 1, 1, 1_000_000_000, 1_100_000_000);
    push_mcap_rec(&mut buf, SPEC_OP_STATISTICS, &stats_body);

    buf.push(SPEC_OP_FOOTER);
    buf.extend_from_slice(&20u64.to_le_bytes());
    buf.extend_from_slice(&summary_start.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    let summary_crc = crc32_ieee(&buf[summary_start as usize..]);
    buf.extend_from_slice(&summary_crc.to_le_bytes());
    buf.extend_from_slice(SPEC_MCAP_MAGIC);

    let ep = read_mcap_strict(&buf).expect("linked-block LZ4 MCAP chunk must decode cleanly");
    assert_eq!(ep.chunks_read, 1);
    assert_eq!(ep.messages.len(), 3);
    assert_eq!(ep.messages[0].data, shared_payload);
    assert_eq!(ep.messages[1].data, shared_payload);
    assert_eq!(ep.messages[2].data, br#"{"ok":1}"#);

    let dir = TempDir::new("mcap_lz4_linked");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/x-mcap".into());
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/robotics/mcap".into(),
            query: String::new(),
            headers,
            body: buf,
        },
    );
    assert_eq!(
        resp.status,
        201,
        "POST /api/v1/robotics/mcap with linked-block LZ4 failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

// ============================================================================
// Test 3: SensorFrame null/NaN joint alignment & ee_pose preservation
// ============================================================================

#[test]
fn sensor_frame_null_joints_preserve_alignment_and_ee_pose() {
    let dir = TempDir::new("sensor_nan_joints");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let payload = r#"{
            "frame_id": "frm_nan_01",
            "embodiment_id": "franka_panda",
            "episode_id": "ep_nan_align",
            "step_index": 0,
            "joint_positions": [0.1, null, 0.3, 0.4, null, 0.6, 0.7],
            "joint_velocities": [0.01, null, 0.03],
            "joint_torques": [1.0, null, 3.0],
            "action_chunk": [0.5, null, 0.9],
            "ee_pose": [0.4, null, 0.85, 0.0, 0.0, 0.0, 1.0]
        }"#;
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: payload.as_bytes().to_vec(),
            },
        );
        assert_eq!(
            resp.status,
            201,
            "POST /api/v1/robotics/frames failed: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let body_json = json::parse(&String::from_utf8_lossy(&resp.body)).expect("parse response");
        let jp = body_json
            .get("joint_positions")
            .and_then(JsonValue::as_array)
            .expect("joint_positions array");
        assert_eq!(jp.len(), 7, "7-DoF joint_positions must not drop null elements: {jp:?}");
        assert_eq!(jp[1], JsonValue::Null, "joint[1] must remain null");
        assert!(
            (jp[2].as_f64().unwrap() - 0.3).abs() < 1e-5,
            "joint[2] must stay at index 2 (got {:?})",
            jp[2]
        );
        assert_eq!(jp[4], JsonValue::Null, "joint[4] must remain null");
        assert!(
            (jp[6].as_f64().unwrap() - 0.7).abs() < 1e-5,
            "joint[6] must stay at index 6 (got {:?})",
            jp[6]
        );

        let pose = body_json
            .get("ee_pose")
            .and_then(JsonValue::as_array)
            .expect("ee_pose array");
        assert_eq!(pose.len(), 7);
        assert_eq!(
            pose[1],
            JsonValue::Null,
            "null/NaN ee_pose element must not be silently coerced to 0.0: {pose:?}"
        );
        assert!((pose[2].as_f64().unwrap() - 0.85).abs() < 1e-9);

        // Non-numeric junk inside joint_positions or ee_pose must be rejected with 400
        for bad_body in [
            r#"{"episode_id":"ep_bad","joint_positions":[0.1,"bad",0.3]}"#,
            r#"{"episode_id":"ep_bad","ee_pose":[0.4,"bad",0.85,0.0,0.0,0.0,1.0]}"#,
        ] {
            let bad_resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/robotics/frames".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: bad_body.as_bytes().to_vec(),
                },
            );
            assert_eq!(
                bad_resp.status,
                400,
                "invalid non-numeric sensor element must return 400, got {}: {}",
                bad_resp.status,
                String::from_utf8_lossy(&bad_resp.body)
            );
        }
    }

    // Reopen DB (tests WAL/LSM decode_bin -> from_json round-trip!) and verify LeRobot export
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    let exported = db
        .export_lerobot_episode("ep_nan_align")
        .expect("export_lerobot_episode");
    let steps = exported
        .get("steps")
        .and_then(JsonValue::as_array)
        .expect("steps array");
    assert_eq!(steps.len(), 1);
    let state = steps[0]
        .get("observation.state")
        .and_then(JsonValue::as_array)
        .expect("observation.state");
    assert_eq!(state.len(), 7, "reopened joint vector must keep length 7");
    assert_eq!(state[1], JsonValue::Null);
    assert!((state[2].as_f64().unwrap() - 0.3).abs() < 1e-5);
    let pose = steps[0]
        .get("observation.ee_pose")
        .and_then(JsonValue::as_array)
        .expect("observation.ee_pose");
    assert_eq!(pose[1], JsonValue::Null, "reopened ee_pose[1] must stay null, not 0.0");

    // Direct Rust SensorFrame encode_bin/decode_bin round-trip with NaN
    let sf = SensorFrame::from_json(
        &json::parse(r#"{"joint_positions":[1.0,null,3.0],"ee_pose":[0.1,null,0.3,0,0,0,1]}"#)
            .unwrap(),
    )
    .unwrap();
    let rt = SensorFrame::decode_bin(&sf.encode_bin()).unwrap();
    assert_eq!(rt.joint_positions.len(), 3);
    assert!(rt.joint_positions[1].is_nan());
    assert!((rt.joint_positions[2] - 3.0).abs() < 1e-6);
    assert!(rt.ee_pose[1].is_nan());
}

// ============================================================================
// Test 4: PGwire RowDescription + DataRows for ANALYZE, DETECT, CLUSTER
// ============================================================================

fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
}

fn pg_read_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read pg msg hdr");
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len.saturating_sub(4)];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).expect("read pg payload");
        }
        msgs.push((tag, payload));
        if tag == b'Z' {
            break;
        }
    }
    msgs
}

fn pg_startup(stream: &mut TcpStream) {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(b"user\0default\0database\0default\0\0");
    let len = (body.len() + 4) as u32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
    let _ = pg_read_until_ready(stream);
}

fn parse_row_description_cols(payload: &[u8]) -> Vec<String> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2usize;
    let mut cols = Vec::with_capacity(count);
    for _ in 0..count {
        let nul = payload[pos..].iter().position(|&b| b == 0).unwrap();
        cols.push(String::from_utf8_lossy(&payload[pos..pos + nul]).into_owned());
        pos += nul + 1 + 18;
    }
    cols
}

fn pg_simple_query_msgs(stream: &mut TcpStream, sql: &str) -> Vec<(u8, Vec<u8>)> {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    pg_write_msg(stream, b'Q', &payload);
    stream.flush().unwrap();
    pg_read_until_ready(stream)
}

fn pg_extended_query_msgs(
    stream: &mut TcpStream,
    sql: &str,
    describe_stmt: bool,
) -> Vec<(u8, Vec<u8>)> {
    // Parse ('P')
    let mut parse = Vec::new();
    parse.push(0); // unnamed stmt
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);

    if describe_stmt {
        // Describe Statement ('D' 'S' "")
        pg_write_msg(stream, b'D', &[b'S', 0]);
    }

    // Bind ('B')
    let mut bind = Vec::new();
    bind.push(0); // unnamed portal
    bind.push(0); // unnamed stmt
    bind.extend_from_slice(&0u16.to_be_bytes()); // param formats
    bind.extend_from_slice(&0u16.to_be_bytes()); // param values
    bind.extend_from_slice(&0u16.to_be_bytes()); // result formats
    pg_write_msg(stream, b'B', &bind);

    if !describe_stmt {
        // Describe Portal ('D' 'P' "")
        pg_write_msg(stream, b'D', &[b'P', 0]);
    }

    // Execute ('E')
    let mut exec = Vec::new();
    exec.push(0);
    exec.extend_from_slice(&0u32.to_be_bytes()); // unlimited rows
    pg_write_msg(stream, b'E', &exec);

    // Sync ('S')
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    pg_read_until_ready(stream)
}

#[test]
fn pgwire_analytics_and_cluster_send_rows_simple_and_extended() {
    let dir = TempDir::new("pgwire_analytics_rows");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // Seed spans covering cohort retention, drift, correlation, changepoints, and failure clustering
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut spans = Vec::new();
    for i in 0..20u64 {
        let tid = TraceId::new_random();
        let is_shifted = i >= 10;
        let dur_ms = if is_shifted { 500 + i * 5 } else { 10 + (i % 3) };
        let start_ns = base_ns + i * 1_000_000_000;
        let end_ns = start_ns + dur_ms * 1_000_000;
        let is_err = i % 4 == 0;
        spans.push(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            name: format!("step_{i}"),
            user_id: format!("u_{}", i % 5),
            step_index: (i / 5) as u32,
            model: if is_shifted {
                "gpt-5".into()
            } else {
                "gpt-4o".into()
            },
            cost_usd: (dur_ms as f64) * 0.001,
            start_ns,
            end_ns,
            status: if is_err {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            status_message: if is_err {
                if i % 8 == 0 {
                    "timeout waiting for tool response".into()
                } else {
                    "rate limit exceeded 429".into()
                }
            } else {
                String::new()
            },
            ..Span::default()
        });
    }
    db.ingest_spans(spans).expect("ingest spans");

    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    let mut stream = TcpStream::connect(&pg.addr).expect("connect pgwire");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    pg_startup(&mut stream);

    let cases: [(&str, &[&str]); 5] = [
        (
            "ANALYZE COHORT_RETENTION FROM spans (user_id, step_index)",
            &[
                "cohort_bucket",
                "cohort_size",
                "period_offset",
                "retained_count",
                "retention_rate",
            ],
        ),
        (
            "ANALYZE DRIFT FROM spans (duration_ms, model = 'gpt-4o' VS 'gpt-5')",
            &[
                "baseline_count",
                "current_count",
                "psi",
                "jsd_bits",
                "symmetric_kl",
                "ks_statistic",
                "bins",
            ],
        ),
        (
            "ANALYZE CORRELATION FROM spans (duration_ms, cost_usd)",
            &[
                "col_x",
                "col_y",
                "pearson_r",
                "ols_slope",
                "ols_intercept",
                "r_squared",
                "sample_count",
            ],
        ),
        (
            "DETECT CHANGEPOINTS FROM spans (duration_ms) ORDER BY start_ns DRIFT 0.5 THRESHOLD 2.0",
            &["index", "kind", "value", "statistic", "direction"],
        ),
        (
            "CLUSTER FAILURES K=2",
            &[
                "cluster_id",
                "count",
                "cohesion",
                "root_cause_label",
                "top_tools",
                "distinct_users",
                "distinct_traces",
                "avg_latency_ms",
                "total_cost_usd",
                "error_rate",
                "sample_error",
            ],
        ),
    ];

    for (sql, expected_cols) in cases {
        // 1. Simple Query
        let msgs = pg_simple_query_msgs(&mut stream, sql);
        assert!(
            !msgs.iter().any(|(t, _)| *t == b'E'),
            "Simple Query failed for `{sql}`: {msgs:?}"
        );
        let row_desc = msgs
            .iter()
            .find(|(t, _)| *t == b'T')
            .unwrap_or_else(|| panic!("Simple Query sent no RowDescription ('T') for `{sql}`: {msgs:?}"));
        let got_cols = parse_row_description_cols(&row_desc.1);
        let exp: Vec<String> = expected_cols.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(got_cols, exp, "Simple Query columns mismatch for `{sql}`");
        let data_rows = msgs.iter().filter(|(t, _)| *t == b'D').count();
        assert!(
            data_rows >= 1,
            "Simple Query sent 0 DataRows for `{sql}`: {msgs:?}"
        );

        // 2. Extended Query (Describe Portal)
        let ext_p = pg_extended_query_msgs(&mut stream, sql, false);
        assert!(
            !ext_p.iter().any(|(t, _)| *t == b'E'),
            "Extended Query (Describe 'P') failed for `{sql}`: {ext_p:?}"
        );
        let rd_p = ext_p
            .iter()
            .find(|(t, _)| *t == b'T')
            .unwrap_or_else(|| panic!("Extended Query (Describe 'P') sent no RowDescription for `{sql}`"));
        assert_eq!(parse_row_description_cols(&rd_p.1), exp);
        assert!(
            ext_p.iter().filter(|(t, _)| *t == b'D').count() >= 1,
            "Extended Query (Describe 'P') sent 0 DataRows for `{sql}`"
        );

        // 3. Extended Query (Describe Statement without Describe Portal)
        let ext_s = pg_extended_query_msgs(&mut stream, sql, true);
        assert!(
            !ext_s.iter().any(|(t, _)| *t == b'E'),
            "Extended Query (Describe 'S') failed for `{sql}`: {ext_s:?}"
        );
        let rd_s = ext_s
            .iter()
            .find(|(t, _)| *t == b'T')
            .unwrap_or_else(|| panic!("Extended Query (Describe 'S') sent no RowDescription for `{sql}`"));
        assert_eq!(parse_row_description_cols(&rd_s.1), exp);
        assert!(
            ext_s.iter().filter(|(t, _)| *t == b'D').count() >= 1,
            "Extended Query (Describe 'S') sent 0 DataRows for `{sql}`"
        );
    }

    // 4. CLUSTER FAILURES must also work inside a READ ONLY transaction
    let begin_ro = pg_simple_query_msgs(&mut stream, "BEGIN READ ONLY");
    assert!(!begin_ro.iter().any(|(t, _)| *t == b'E'));
    let ro_cl = pg_simple_query_msgs(&mut stream, "CLUSTER FAILURES K=2");
    assert!(
        !ro_cl.iter().any(|(t, _)| *t == b'E'),
        "CLUSTER FAILURES must be allowed in READ ONLY tx: {ro_cl:?}"
    );
    assert!(ro_cl.iter().any(|(t, _)| *t == b'T'));
    assert!(ro_cl.iter().any(|(t, _)| *t == b'D'));
    let _ = pg_simple_query_msgs(&mut stream, "COMMIT");

    // 5. Extended REPLAY now returns static 5-column RowDescription on Describe('S') matching
    //    its DataRow, while out-of-scope keywords and parenthesized SELECT keep NoData so
    //    clients like asyncpg never hit 0A000 column-count mismatch.
    let replay_tid = db
        .query("SELECT trace_id FROM spans LIMIT 1")
        .unwrap()
        .rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    let replay_sql = format!("REPLAY '{replay_tid}' FROM STEP 0");
    let replay_msgs = pg_extended_query_msgs(&mut stream, &replay_sql, true);
    assert!(
        !replay_msgs.iter().any(|(t, _)| *t == b'E'),
        "Extended REPLAY via Describe('S') must not error: {replay_msgs:?}"
    );
    assert!(
        replay_msgs.iter().any(|(t, _)| *t == b'T'),
        "Extended REPLAY via Describe('S') must send RowDescription: {replay_msgs:?}"
    );
    assert!(
        replay_msgs.iter().any(|(t, _)| *t == b'D'),
        "Extended REPLAY via Describe('S') must send DataRow: {replay_msgs:?}"
    );

    let parse_describe_stmt = |stream: &mut TcpStream, sql: &str| -> Vec<(u8, Vec<u8>)> {
        let mut parse = Vec::new();
        parse.push(0);
        parse.extend_from_slice(sql.as_bytes());
        parse.push(0);
        parse.extend_from_slice(&0u16.to_be_bytes());
        pg_write_msg(stream, b'P', &parse);
        pg_write_msg(stream, b'D', &[b'S', 0]);
        pg_write_msg(stream, b'S', &[]);
        stream.flush().unwrap();
        pg_read_until_ready(stream)
    };
    let desc_msgs = parse_describe_stmt(&mut stream, "DESC spans");
    assert!(
        desc_msgs.iter().any(|(t, _)| *t == b'T'),
        "Describe('S') must send RowDescription for `DESC spans`: {desc_msgs:?}"
    );
    for sql in [
        "SCAN spans",
        "SEARCH 'timeout'",
        "HYBRID 'timeout' LIMIT 5",
        "DISCOVER",
        "SIMULATE",
        "PROVE",
        "REHYDRATE",
        "SYNC",
        "SLICE",
        "STATS",
        "EXPORT",
        "CHECK",
        "(SELECT 1, 2)",
    ] {
        let msgs = parse_describe_stmt(&mut stream, sql);
        assert!(
            !msgs.iter().any(|(t, _)| *t == b'T'),
            "Describe('S') must keep NoData (no RowDescription) for `{sql}`: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|(t, _)| *t == b'n'),
            "Describe('S') must return NoData for `{sql}`: {msgs:?}"
        );
    }
}

// ============================================================================
// Test 5: Experiments Pareto & DIFF handling of ungraded experiments
// ============================================================================

#[test]
fn experiments_pareto_and_diff_handle_ungraded_metric() {
    let dir = TempDir::new("experiments_ungraded_pareto");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    for name in ["exp_graded", "exp_ungraded", "exp_zero_score"] {
        db.put_experiment(
            Experiment::from_json(&json::parse(&format!(r#"{{"name":"{name}"}}"#)).unwrap())
                .unwrap(),
        )
        .unwrap();
    }

    let base_ns = now_unix_nanos();
    let mut spans = Vec::new();
    let mut scores = Vec::new();
    for i in 0..5u64 {
        let item_id = format!("item_{i}");

        // 1. exp_graded: cost=$0.10, latency=100ms, correctness=0.9
        let t_g = TraceId::new_random();
        spans.push(Span {
            trace_id: t_g,
            span_id: SpanId::new_random(),
            name: "run".into(),
            experiment_id: "exp_graded".into(),
            dataset_item_id: item_id.clone(),
            cost_usd: 0.10,
            start_ns: base_ns,
            end_ns: base_ns + 100_000_000,
            ..Span::default()
        });
        scores.push(EvalScore {
            score_id: format!("g_{i}"),
            trace_id: t_g,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(0.9),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "exp_graded".into(),
            dataset_item_id: item_id.clone(),
            created_ns: base_ns + i,
            version_ns: base_ns + i,
        });

        // 2. exp_ungraded: cheaper ($0.01) and faster (10ms), graded ONLY on `fluency`
        //    (ZERO `correctness` scores!)
        let t_u = TraceId::new_random();
        spans.push(Span {
            trace_id: t_u,
            span_id: SpanId::new_random(),
            name: "run".into(),
            experiment_id: "exp_ungraded".into(),
            dataset_item_id: item_id.clone(),
            cost_usd: 0.01,
            start_ns: base_ns,
            end_ns: base_ns + 10_000_000,
            ..Span::default()
        });
        scores.push(EvalScore {
            score_id: format!("u_fluency_{i}"),
            trace_id: t_u,
            span_id: None,
            name: "fluency".into(),
            value_num: Some(0.8),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "exp_ungraded".into(),
            dataset_item_id: item_id.clone(),
            created_ns: base_ns + i,
            version_ns: base_ns + i,
        });

        // 3. exp_zero_score: cost=$0.02, latency=20ms, genuinely graded correctness=0.0
        let t_z = TraceId::new_random();
        spans.push(Span {
            trace_id: t_z,
            span_id: SpanId::new_random(),
            name: "run".into(),
            experiment_id: "exp_zero_score".into(),
            dataset_item_id: item_id.clone(),
            cost_usd: 0.02,
            start_ns: base_ns,
            end_ns: base_ns + 20_000_000,
            ..Span::default()
        });
        scores.push(EvalScore {
            score_id: format!("z_{i}"),
            trace_id: t_z,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(0.0),
            value_bool: Some(false),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "exp_zero_score".into(),
            dataset_item_id: item_id,
            created_ns: base_ns + i,
            version_ns: base_ns + i,
        });
    }
    db.ingest_spans(spans).unwrap();
    db.put_scores(scores).unwrap();

    // 1. GET /api/v1/experiments/pareto?metric=correctness
    let pareto_resp = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/experiments/pareto".into(),
            query: "metric=correctness".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(pareto_resp.status, 200);
    let pareto_json = json::parse(&String::from_utf8_lossy(&pareto_resp.body)).unwrap();
    let frontier: Vec<&str> = pareto_json
        .get("pareto_frontier")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(
        !frontier.contains(&"exp_ungraded"),
        "ungraded experiment must NOT join Pareto frontier: {frontier:?}"
    );
    assert!(frontier.contains(&"exp_graded"), "graded run must be on frontier: {frontier:?}");
    assert!(
        frontier.contains(&"exp_zero_score"),
        "genuinely 0.0-scored cheaper run must remain eligible for frontier: {frontier:?}"
    );

    let exps = pareto_json
        .get("experiments")
        .and_then(JsonValue::as_array)
        .unwrap();
    let zero_entry = exps
        .iter()
        .find(|e| e.get("experiment_id").and_then(JsonValue::as_str) == Some("exp_zero_score"))
        .expect("exp_zero_score in pareto experiments");
    assert_eq!(
        zero_entry.get("scored_count"),
        Some(&JsonValue::Int(5)),
        "pareto summary must expose scored_count"
    );
    assert_eq!(zero_entry.get("mean_score"), Some(&JsonValue::Float(0.0)));

    if let Some(ungraded_entry) = exps
        .iter()
        .find(|e| e.get("experiment_id").and_then(JsonValue::as_str) == Some("exp_ungraded"))
    {
        assert_eq!(ungraded_entry.get("scored_count"), Some(&JsonValue::Int(0)));
        assert_eq!(
            ungraded_entry.get("mean_score"),
            Some(&JsonValue::Null),
            "ungraded experiment in pareto must report mean_score: null, not 0.0: {ungraded_entry:?}"
        );
    }

    // 2. POST /api/v1/experiments/diff comparing exp_graded vs exp_ungraded on correctness
    let diff_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/experiments/diff".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"exp_a":"exp_graded","exp_b":"exp_ungraded","metric":"correctness"}"#.to_vec(),
        },
    );
    assert_eq!(diff_resp.status, 200);
    let diff_json = json::parse(&String::from_utf8_lossy(&diff_resp.body)).unwrap();
    let exp_b = diff_json.get("exp_b").expect("exp_b summary");
    assert_eq!(exp_b.get("scored_count"), Some(&JsonValue::Int(0)));
    assert_eq!(
        exp_b.get("mean_score"),
        Some(&JsonValue::Null),
        "DIFF must report mean_score: null for ungraded experiment, not 0.0: {exp_b:?}"
    );
    let welch_delta = diff_json
        .get("welch_t_test")
        .and_then(|w| w.get("delta_b_minus_a"));
    assert_eq!(
        welch_delta,
        Some(&JsonValue::Null),
        "DIFF welch_t_test must not fabricate delta from 0.0 for ungraded experiment"
    );

    // 3. SQL DIFF EXPERIMENTS must also emit Null for ungraded mean_score
    let sql_diff = db
        .query("DIFF EXPERIMENTS 'exp_graded' VS 'exp_ungraded' METRIC 'correctness'")
        .unwrap();
    assert_eq!(sql_diff.rows.len(), 2);
    assert_eq!(
        sql_diff.rows[1][2],
        JsonValue::Null,
        "SQL DIFF EXPERIMENTS must emit NULL for ungraded mean_score"
    );
}

// ============================================================================
// Test 6: Geo gate score writes resolve trace tenant from durable storage after restart
// ============================================================================

#[test]
fn geo_gate_score_writes_resolve_trace_tenant_after_restart() {
    let dir = TempDir::new("geo_score_restart");
    let eu_trace = TraceId::new_random();

    let open_geo_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        TrajectDb::open(cfg).expect("open geo db")
    };

    // Phase 1: Configure geo policy, ingest EU trace, write score without tenant field -> 201, flush
    {
        let db = open_geo_db(dir.0.as_path());
        let eu = RegionId::new("eu-west-1").unwrap();
        let us = RegionId::new("us-east-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
        )
        .unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("us-corp", us.clone(), vec![us]).unwrap(),
        )
        .unwrap();

        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
        db.ingest_spans(vec![Span {
            trace_id: eu_trace,
            span_id: SpanId::new_random(),
            name: "eu_root".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: attrs,
            ..Span::default()
        }])
        .expect("EU span must be accepted in eu-west-1");

        let score_body = format!(
            r#"{{"trace_id":"{}","name":"accuracy","value_num":0.95}}"#,
            eu_trace.to_hex()
        );
        let resp_before = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/scores".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: score_body.into_bytes(),
            },
        );
        assert_eq!(
            resp_before.status,
            201,
            "score write before restart must succeed: {}",
            String::from_utf8_lossy(&resp_before.body)
        );

        // Flush spans into columnar segment so span_memtable is empty on restart!
        db.flush().expect("flush segments");
    }

    // Phase 2: Restart DB (empty in-memory trace_tenant_cache) and repeat the exact same score write!
    {
        let db = open_geo_db(dir.0.as_path());

        let score_body = format!(
            r#"{{"trace_id":"{}","name":"accuracy_post_restart","value_num":0.97}}"#,
            eu_trace.to_hex()
        );
        let resp_after = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/scores".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: score_body.into_bytes(),
            },
        );
        assert_eq!(
            resp_after.status,
            201,
            "score write after flush+restart must resolve trace tenant from durable storage: {}",
            String::from_utf8_lossy(&resp_after.body)
        );

        // Sibling path: RL signal referencing persisted EU trace must also succeed after restart
        db.put_rl_signal(RlSignal {
            signal_id: "sig_post_restart".into(),
            trace_id: eu_trace,
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        })
        .expect("put_rl_signal for persisted EU trace must succeed after restart");

        // Fail-closed positive control 1: unknown trace without tenant must still be denied!
        let unknown_tid = TraceId::new_random();
        let unknown_resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/scores".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: format!(
                    r#"{{"trace_id":"{}","name":"accuracy","value_num":0.5}}"#,
                    unknown_tid.to_hex()
                )
                .into_bytes(),
            },
        );
        assert_eq!(
            unknown_resp.status,
            403,
            "unattributed score for unknown trace must stay denied fail-closed: {}",
            String::from_utf8_lossy(&unknown_resp.body)
        );

        // Fail-closed positive control 2: explicit wrong-region tenant in score must still be denied!
        let wrong_region_resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/scores".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: format!(
                    r#"{{"trace_id":"{}","name":"accuracy","value_num":0.5,"rationale":"{{\"org_id\":\"us-corp\"}}"}}"#,
                    eu_trace.to_hex()
                )
                .into_bytes(),
            },
        );
        assert_eq!(
            wrong_region_resp.status,
            403,
            "score explicitly tagged with us-corp must stay denied in eu-west-1: {}",
            String::from_utf8_lossy(&wrong_region_resp.body)
        );
    }
}

// ============================================================================
// Test 7: Legacy v1.12.0 MCAP 0x0A DataEnd compatibility & level-2 Multi-Raft gate
// ============================================================================

#[test]
fn mcap_legacy_0x0a_data_end_and_apply_level_gate() {
    let dir = TempDir::new("mcap_legacy_and_levels");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // 1. Legacy 0x0A DataEnd + summary files (all 3 compressions) remain readable by both
    //    read_mcap and read_mcap_strict, and upload with 201 at both level 1 and level 2.
    let mut legacy_none_bytes = Vec::new();
    for comp in [
        McapCompression::None,
        McapCompression::Lz4,
        McapCompression::Zstd,
    ] {
        let mut w = McapWriter::new(
            McapHeader::default(),
            McapWriteOptions {
                compression: comp,
                use_chunks: true,
                chunk_target_bytes: 1024,
            },
        );
        let sid = w.add_schema("sensor_msgs/Imu", "jsonschema", b"{}").unwrap();
        let cid = w.add_channel(sid, "/imu", "json", BTreeMap::new()).unwrap();
        w.write_message(&McapMessage {
            channel_id: cid,
            sequence: 0,
            log_time: 1_000_000_000,
            publish_time: 1_000_000_000,
            data: br#"{"accel_z":9.81}"#.to_vec(),
        })
        .unwrap();
        let mut legacy = w.finish().unwrap();
        let parsed_spec = read_mcap_strict(&legacy).unwrap();
        let data_end_off = (parsed_spec.footer.summary_start as usize) - 13;
        assert_eq!(legacy[data_end_off], SPEC_OP_DATA_END);
        // Flip 0x0F -> 0x0A to match v1.12.0 McapWriter::finish() byte-for-byte.
        legacy[data_end_off] = SPEC_OP_ATTACHMENT_INDEX;
        if comp == McapCompression::None {
            legacy_none_bytes = legacy.clone();
        }

        let ep = read_mcap(&legacy).expect("read_mcap must accept legacy 0x0A DataEnd");
        let ep_strict = read_mcap_strict(&legacy)
            .expect("read_mcap_strict must accept legacy 0x0A DataEnd");
        assert_eq!(ep.messages.len(), 1);
        assert_eq!(ep_strict.messages.len(), 1);

        // Upload succeeds at both level 1 and level 2
        for level in [LEVEL_MCAP_SPEC_DECODE - 1, LEVEL_MCAP_SPEC_DECODE] {
            let _scope = ApplyLevelScope::enter(level);
            let mut headers = HashMap::new();
            headers.insert("content-type".into(), "application/x-mcap".into());
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/robotics/mcap".into(),
                    query: String::new(),
                    headers,
                    body: legacy.clone(),
                },
            );
            assert_eq!(
                resp.status,
                201,
                "legacy 0x0A MCAP ({comp:?}) must succeed at apply level {level}: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }

        // Corrupted legacy 0x0A DataEnd CRC must still be rejected
        let mut bad_crc = legacy;
        bad_crc[data_end_off + 9] ^= 0xFF;
        assert!(read_mcap(&bad_crc).is_err());
    }

    // 2. Negative case: 0x0A record inside summary after 0x0F DataEnd must NOT be treated
    //    as a second DataEnd (even with a 4-byte body).
    {
        let mut buf = Vec::new();
        buf.extend_from_slice(SPEC_MCAP_MAGIC);
        let mut hdr = Vec::new();
        push_mcap_str(&mut hdr, "ros2");
        push_mcap_str(&mut hdr, "test");
        push_mcap_rec(&mut buf, SPEC_OP_HEADER, &hdr);
        let schema_body = build_spec_schema_body(1, "s", "raw", b"");
        let chan_body = build_spec_channel_body(1, 1, "/t", "raw");
        let msg_body = build_spec_message_body(1, 0, 100, 100, b"ok");
        push_mcap_rec(&mut buf, SPEC_OP_SCHEMA, &schema_body);
        push_mcap_rec(&mut buf, SPEC_OP_CHANNEL, &chan_body);
        push_mcap_rec(&mut buf, SPEC_OP_MESSAGE, &msg_body);
        let data_crc = crc32_ieee(&buf);
        push_mcap_rec(&mut buf, SPEC_OP_DATA_END, &data_crc.to_le_bytes());
        let summary_start = buf.len() as u64;
        push_mcap_rec(&mut buf, SPEC_OP_ATTACHMENT_INDEX, &[1, 2, 3, 4]);
        let stats_body = build_spec_statistics_body(1, 1, 1, 0, 100, 100);
        push_mcap_rec(&mut buf, SPEC_OP_STATISTICS, &stats_body);
        buf.push(SPEC_OP_FOOTER);
        buf.extend_from_slice(&20u64.to_le_bytes());
        buf.extend_from_slice(&summary_start.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        let summary_crc = crc32_ieee(&buf[summary_start as usize..]);
        buf.extend_from_slice(&summary_crc.to_le_bytes());
        buf.extend_from_slice(SPEC_MCAP_MAGIC);

        let ep = read_mcap_strict(&buf)
            .expect("0x0A inside summary after 0x0F DataEnd must be skipped as AttachmentIndex");
        assert_eq!(ep.messages.len(), 1);
    }

    // 3. Level-1 Multi-Raft apply matches dev for spec 0x0F DataEnd and linked-block LZ4:
    //    both fail at level 1 (500) and succeed at level 2 (201).
    let mut w_spec = McapWriter::new(
        McapHeader::default(),
        McapWriteOptions {
            compression: McapCompression::None,
            use_chunks: false,
            chunk_target_bytes: 1024,
        },
    );
    let sid = w_spec.add_schema("s", "raw", b"").unwrap();
    let cid = w_spec.add_channel(sid, "/t", "raw", BTreeMap::new()).unwrap();
    w_spec
        .write_message(&McapMessage {
            channel_id: cid,
            sequence: 0,
            log_time: 100,
            publish_time: 100,
            data: b"hi".to_vec(),
        })
        .unwrap();
    let spec_0f_bytes = w_spec.finish().unwrap();

    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/x-mcap".into());
    {
        let _lvl1 = ApplyLevelScope::enter(LEVEL_MCAP_SPEC_DECODE - 1);
        let resp_0f = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: headers.clone(),
                body: spec_0f_bytes.clone(),
            },
        );
        assert_eq!(
            resp_0f.status,
            500,
            "level-1 apply must reject spec 0x0F DataEnd like v1.12.0"
        );
        let resp_legacy = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: headers.clone(),
                body: legacy_none_bytes,
            },
        );
        assert_eq!(resp_legacy.status, 201);

        // Unstamped level-1 apply must match dev's immediate 0x0A DataEnd checks even when
        // Footer.summary_start == 0 (CRC mismatch, duplicate 0x0A, wrong length, and
        // Message-after-DataEnd).
        let build_summaryless = |after_msg: &[(u8, Vec<u8>)]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(SPEC_MCAP_MAGIC);
            let mut hdr = Vec::new();
            push_mcap_str(&mut hdr, "ros2");
            push_mcap_str(&mut hdr, "lvl1-0x0a-parity");
            push_mcap_rec(&mut b, SPEC_OP_HEADER, &hdr);
            let sb = build_spec_schema_body(1, "s", "raw", b"");
            let cb = build_spec_channel_body(1, 1, "/t", "raw");
            let mb = build_spec_message_body(1, 0, 100, 100, b"ok");
            push_mcap_rec(&mut b, SPEC_OP_SCHEMA, &sb);
            push_mcap_rec(&mut b, SPEC_OP_CHANNEL, &cb);
            push_mcap_rec(&mut b, SPEC_OP_MESSAGE, &mb);
            for (op, body) in after_msg {
                push_mcap_rec(&mut b, *op, body);
            }
            // Footer with summary_start=0, summary_offset_start=0, summary_crc=0
            let mut ftr = Vec::with_capacity(20);
            ftr.extend_from_slice(&0u64.to_le_bytes());
            ftr.extend_from_slice(&0u64.to_le_bytes());
            ftr.extend_from_slice(&0u32.to_le_bytes());
            push_mcap_rec(&mut b, SPEC_OP_FOOTER, &ftr);
            b.extend_from_slice(SPEC_MCAP_MAGIC);
            b
        };
        let mut prefix = Vec::new();
        prefix.extend_from_slice(SPEC_MCAP_MAGIC);
        let mut hdr = Vec::new();
        push_mcap_str(&mut hdr, "ros2");
        push_mcap_str(&mut hdr, "lvl1-0x0a-parity");
        push_mcap_rec(&mut prefix, SPEC_OP_HEADER, &hdr);
        let sb = build_spec_schema_body(1, "s", "raw", b"");
        let cb = build_spec_channel_body(1, 1, "/t", "raw");
        let mb = build_spec_message_body(1, 0, 100, 100, b"ok");
        push_mcap_rec(&mut prefix, SPEC_OP_SCHEMA, &sb);
        push_mcap_rec(&mut prefix, SPEC_OP_CHANNEL, &cb);
        push_mcap_rec(&mut prefix, SPEC_OP_MESSAGE, &mb);
        let valid_crc = crc32_ieee(&prefix);
        let wrong_crc = valid_crc ^ 0xDEAD_BEEF;

        let lvl1_bad_cases = [
            (
                "0x0A wrong CRC with summary_start=0",
                build_summaryless(&[(SPEC_OP_ATTACHMENT_INDEX, wrong_crc.to_le_bytes().to_vec())]),
            ),
            (
                "duplicate 0x0A with summary_start=0",
                build_summaryless(&[
                    (SPEC_OP_ATTACHMENT_INDEX, valid_crc.to_le_bytes().to_vec()),
                    (SPEC_OP_ATTACHMENT_INDEX, valid_crc.to_le_bytes().to_vec()),
                ]),
            ),
            (
                "0x0A body len != 4 with summary_start=0",
                build_summaryless(&[(SPEC_OP_ATTACHMENT_INDEX, vec![1, 2, 3, 4, 5, 6, 7, 8])]),
            ),
            (
                "Message after 0x0A with summary_start=0",
                build_summaryless(&[
                    (SPEC_OP_ATTACHMENT_INDEX, valid_crc.to_le_bytes().to_vec()),
                    (SPEC_OP_MESSAGE, mb.clone()),
                ]),
            ),
        ];
        for (label, bytes) in lvl1_bad_cases {
            let r = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/robotics/mcap".into(),
                    query: String::new(),
                    headers: headers.clone(),
                    body: bytes,
                },
            );
            assert_eq!(
                r.status,
                500,
                "unstamped level-1 MCAP apply must reject {label} like v1.12.0, got {}: {}",
                r.status,
                String::from_utf8_lossy(&r.body)
            );
        }
    }
    {
        let _lvl2 = ApplyLevelScope::enter(LEVEL_MCAP_SPEC_DECODE);
        let resp_0f = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: headers.clone(),
                body: spec_0f_bytes.clone(),
            },
        );
        assert_eq!(resp_0f.status, 201);
    }

    // Linked-block LZ4 frame check at level 1 vs level 2
    let shared_payload = br#"{"sensor":"lidar","v":42}"#;
    let schema_body = build_spec_schema_body(1, "sensor_msgs/Lidar", "jsonschema", b"{}");
    let chan_body = build_spec_channel_body(1, 1, "/lidar/points", "json");
    let msg1_body = build_spec_message_body(1, 0, 1_000_000_000, 1_000_000_000, shared_payload);
    let msg2_prefix = build_spec_message_body(1, 1, 1_050_000_000, 1_050_000_000, b"");
    let mut block1 = Vec::new();
    push_mcap_rec(&mut block1, SPEC_OP_SCHEMA, &schema_body);
    push_mcap_rec(&mut block1, SPEC_OP_CHANNEL, &chan_body);
    push_mcap_rec(&mut block1, SPEC_OP_MESSAGE, &msg1_body);
    let msg2_len = (msg2_prefix.len() + shared_payload.len()) as u64;
    block1.push(SPEC_OP_MESSAGE);
    block1.extend_from_slice(&msg2_len.to_le_bytes());
    block1.extend_from_slice(&msg2_prefix);
    let cross_offset = (1 + 8 + msg2_prefix.len() + shared_payload.len()) as u16;
    let mut raw_chunk = block1.clone();
    raw_chunk.extend_from_slice(shared_payload);
    let lz4_linked = build_linked_block_lz4_frame(&block1, cross_offset, shared_payload.len(), &[]);
    let mut linked_mcap = Vec::new();
    linked_mcap.extend_from_slice(SPEC_MCAP_MAGIC);
    let mut hdr = Vec::new();
    push_mcap_str(&mut hdr, "ros2");
    push_mcap_str(&mut hdr, "linked-lz4-test");
    push_mcap_rec(&mut linked_mcap, SPEC_OP_HEADER, &hdr);
    let mut chunk_body = Vec::new();
    chunk_body.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    chunk_body.extend_from_slice(&1_050_000_000u64.to_le_bytes());
    chunk_body.extend_from_slice(&(raw_chunk.len() as u64).to_le_bytes());
    chunk_body.extend_from_slice(&crc32_ieee(&raw_chunk).to_le_bytes());
    push_mcap_str(&mut chunk_body, "lz4");
    chunk_body.extend_from_slice(&(lz4_linked.len() as u64).to_le_bytes());
    chunk_body.extend_from_slice(&lz4_linked);
    push_mcap_rec(&mut linked_mcap, SPEC_OP_CHUNK, &chunk_body);
    let data_crc = crc32_ieee(&linked_mcap);
    push_mcap_rec(&mut linked_mcap, SPEC_OP_DATA_END, &data_crc.to_le_bytes());
    let summary_start = linked_mcap.len() as u64;
    push_mcap_rec(&mut linked_mcap, SPEC_OP_SCHEMA, &schema_body);
    push_mcap_rec(&mut linked_mcap, SPEC_OP_CHANNEL, &chan_body);
    let stats_body = build_spec_statistics_body(2, 1, 1, 1, 1_000_000_000, 1_050_000_000);
    push_mcap_rec(&mut linked_mcap, SPEC_OP_STATISTICS, &stats_body);
    linked_mcap.push(SPEC_OP_FOOTER);
    linked_mcap.extend_from_slice(&20u64.to_le_bytes());
    linked_mcap.extend_from_slice(&summary_start.to_le_bytes());
    linked_mcap.extend_from_slice(&0u64.to_le_bytes());
    let summary_crc = crc32_ieee(&linked_mcap[summary_start as usize..]);
    linked_mcap.extend_from_slice(&summary_crc.to_le_bytes());
    linked_mcap.extend_from_slice(SPEC_MCAP_MAGIC);

    // Replace 0x0F -> 0x0A so level-1 hits the LZ4 B.Indep=0 check directly
    let mut linked_mcap_lvl1 = linked_mcap.clone();
    linked_mcap_lvl1[(summary_start as usize) - 13] = SPEC_OP_ATTACHMENT_INDEX;
    {
        let _lvl1 = ApplyLevelScope::enter(LEVEL_MCAP_SPEC_DECODE - 1);
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: headers.clone(),
                body: linked_mcap_lvl1,
            },
        );
        assert_eq!(resp.status, 500);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            body.contains("B.Indep=0"),
            "level-1 apply must return legacy B.Indep=0 error, got: {body}"
        );
    }
    {
        let _lvl2 = ApplyLevelScope::enter(LEVEL_MCAP_SPEC_DECODE);
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers,
                body: linked_mcap.clone(),
            },
        );
        assert_eq!(resp.status, 201, "{}", String::from_utf8_lossy(&resp.body));
    }

    // 4. Real Multi-Raft shard held at apply level 1 (`preserve_downgrade = true`) stamps
    //    `mcap_spec_decode` and applies both spec 0x0F DataEnd and linked-block LZ4 (B.Indep=0)
    //    uploads with HTTP 201 without halting apply.
    {
        use std::sync::Arc;
        use trajectdb::cluster::multi_raft::{
            MCAP_SPEC_DECODE_CAPABILITY, MULTI_RAFT_SUPPORTED_OPS, MultiRaftCmd, ShardRaftConfig,
            ShardRaftGroup,
        };
        assert!(MULTI_RAFT_SUPPORTED_OPS.contains(&MCAP_SPEC_DECODE_CAPABILITY));
        let mr_dir = TempDir::new("mcap_multiraft_spec_decode");
        let mr_db = Arc::new(TrajectDb::open(DbConfig::new(mr_dir.0.join("db"))).unwrap());
        let mut scfg = ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            mr_dir.0.join("raft"),
            Arc::clone(&mr_db),
        );
        scfg.preserve_downgrade = true;
        let group = ShardRaftGroup::open(scfg).expect("open single-node ShardRaftGroup");
        group.trigger_election().expect("elect leader");
        group.apply_committed().expect("apply election noop");
        assert_eq!(
            group.status().unwrap().apply_level,
            1,
            "preserve_downgrade must keep the shard at apply level 1 so the stamped level-1 MCAP path is exercised"
        );
        for (label, payload) in [
            ("spec 0x0F DataEnd", &spec_0f_bytes),
            ("linked-block LZ4", &linked_mcap),
        ] {
            let mut req_headers = BTreeMap::new();
            req_headers.insert("content-type".into(), "application/x-mcap".into());
            let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(payload),
                headers: req_headers,
                auth_token: None,
                principal: None,
            };
            let (idx, term, span_count) = group
                .propose_cmd_local(cmd, None)
                .unwrap_or_else(|e| panic!("propose {label} failed: {e}"))
                .unwrap_or_else(|nl| panic!("unexpected NotLeader for {label}: {nl:?}"));
            group.apply_committed().expect("apply committed MCAP entry");
            let receipt = group
                .wait_for_commit(idx, term, span_count, Duration::from_secs(5))
                .unwrap_or_else(|e| panic!("wait_for_commit {label} failed: {e}"));
            assert_eq!(
                receipt.http_status,
                Some(201),
                "Multi-Raft level-1 apply of {label} must return 201, got {receipt:?}"
            );
        }
    }
}

// ============================================================================
// Test 8: SensorFrame finite numeric strings & level-2 Multi-Raft gate
// ============================================================================

#[test]
fn sensor_frame_numeric_strings_and_apply_level_gate() {
    let dir = TempDir::new("sensor_numeric_strings_levels");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // 1. Finite numeric strings remain accepted on direct writes (and level 2).
    let str_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/robotics/frames".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"frame_id":"s1","episode_id":"ep_str","joint_positions":["0.5","0.25",-0.125],"ee_pose":["0.4","0.2","0.85",0,0,0,1]}"#.to_vec(),
        },
    );
    assert_eq!(
        str_resp.status,
        201,
        "finite numeric strings must be accepted: {}",
        String::from_utf8_lossy(&str_resp.body)
    );
    let exp = db.export_lerobot_episode("ep_str").unwrap();
    let step0 = &exp.get("steps").and_then(JsonValue::as_array).unwrap()[0];
    let state = step0
        .get("observation.state")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(state.len(), 3);
    assert!((state[0].as_f64().unwrap() - 0.5).abs() < 1e-6);
    assert!((state[1].as_f64().unwrap() - 0.25).abs() < 1e-6);
    assert!((state[2].as_f64().unwrap() - (-0.125)).abs() < 1e-6);
    let pose = step0
        .get("observation.ee_pose")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!((pose[0].as_f64().unwrap() - 0.4).abs() < 1e-9);

    // Non-finite numeric strings ("NaN", "inf", "-inf") and non-numeric strings return 400.
    for bad in [
        r#"{"episode_id":"ep_nf","joint_positions":["NaN"]}"#,
        r#"{"episode_id":"ep_nf","joint_positions":["inf"]}"#,
        r#"{"episode_id":"ep_nf","joint_positions":["-inf"]}"#,
        r#"{"episode_id":"ep_nf","ee_pose":["NaN",0,0,0,0,0,1]}"#,
    ] {
        let r = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: bad.as_bytes().to_vec(),
            },
        );
        assert_eq!(r.status, 400, "non-finite string must return 400: {bad}");
    }

    // 2. Level-1 Multi-Raft apply matches dev drop-and-shift behaviour identically.
    let body_null = br#"{"episode_id":"ep_l1_null","frame_id":"f1","joint_positions":[0.5,null,1.5]}"#;
    let body_bad = br#"{"episode_id":"ep_l1_bad","frame_id":"f2","joint_positions":[0.1,"bad",0.3]}"#;
    {
        let _lvl1 = ApplyLevelScope::enter(LEVEL_SENSOR_FRAME_NULL_ALIGNMENT - 1);
        let r_null = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body_null.to_vec(),
            },
        );
        assert_eq!(r_null.status, 201);
        let j_null = json::parse(&String::from_utf8_lossy(&r_null.body)).unwrap();
        let jp_null = j_null
            .get("joint_positions")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(jp_null.len(), 2, "level-1 must keep dev drop-and-shift length 2");

        let r_bad = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body_bad.to_vec(),
            },
        );
        assert_eq!(r_bad.status, 201, "level-1 must keep dev 201 for non-numeric element");
        let j_bad = json::parse(&String::from_utf8_lossy(&r_bad.body)).unwrap();
        let jp_bad = j_bad
            .get("joint_positions")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(jp_bad.len(), 2);

        // Unmarked persisted frames (dev / level-1 rows) decode with legacy drop-and-shift
        // semantics matching v1.12.0; frames carrying `"nan_positional":true` preserve NaN slots!
        let legacy_persisted =
            br#"{"joint_positions":[0.5,null,1.5],"ee_pose":[0.1,null,0.3,0,0,0,1]}"#;
        let sf_legacy = SensorFrame::decode_bin(legacy_persisted).unwrap();
        assert_eq!(sf_legacy.joint_positions, vec![0.5_f32, 1.5_f32]);
        assert_eq!(sf_legacy.ee_pose[1], 0.0);

        let marked_persisted = br#"{"nan_positional":true,"joint_positions":[0.5,null,1.5],"ee_pose":[0.1,null,0.3,0,0,0,1]}"#;
        let sf_marked = SensorFrame::decode_bin(marked_persisted).unwrap();
        assert_eq!(sf_marked.joint_positions.len(), 3);
        assert!(sf_marked.joint_positions[1].is_nan());
        assert!(sf_marked.ee_pose[1].is_nan());
    }

    // 3. Level-2 Multi-Raft apply enforces positional null preservation and element validation.
    {
        let _lvl2 = ApplyLevelScope::enter(LEVEL_SENSOR_FRAME_NULL_ALIGNMENT);
        let r_null = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body_null.to_vec(),
            },
        );
        assert_eq!(r_null.status, 201);
        let j_null = json::parse(&String::from_utf8_lossy(&r_null.body)).unwrap();
        let jp_null = j_null
            .get("joint_positions")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(jp_null.len(), 3);
        assert_eq!(jp_null[1], JsonValue::Null);

        let r_bad = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body_bad.to_vec(),
            },
        );
        assert_eq!(r_bad.status, 400);
    }
}

// ============================================================================
// Test 9: Geo gate trace-tenant storage lookup apply-level gate (all 4 paths)
// ============================================================================

#[test]
fn geo_gate_all_four_paths_respect_apply_level_after_restart() {
    let dir = TempDir::new("geo_all_four_apply_levels");
    let eu_traces: [TraceId; 4] = [
        TraceId::new_random(),
        TraceId::new_random(),
        TraceId::new_random(),
        TraceId::new_random(),
    ];

    let open_geo_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        TrajectDb::open(cfg).expect("open geo db")
    };

    {
        let db = open_geo_db(dir.0.as_path());
        let eu = RegionId::new("eu-west-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
        )
        .unwrap();
        let spans: Vec<Span> = eu_traces
            .iter()
            .enumerate()
            .map(|(i, tid)| {
                let mut attrs = BTreeMap::new();
                attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
                Span {
                    trace_id: *tid,
                    span_id: SpanId::new_random(),
                    name: format!("eu_root_{i}"),
                    kind: SpanKind::Llm,
                    status: SpanStatus::Ok,
                    start_ns: now_unix_nanos(),
                    end_ns: now_unix_nanos() + 1_000,
                    attributes: attrs,
                    ..Span::default()
                }
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    let db = open_geo_db(dir.0.as_path());
    let cache_only_http_cases = [
        (
            "/api/v1/scores",
            format!(
                r#"{{"trace_id":"{}","name":"acc","value_num":0.9}}"#,
                eu_traces[0].to_hex()
            ),
        ),
        (
            "/api/v1/rl/signals",
            format!(
                r#"{{"signal_id":"rl_lvl","trace_id":"{}","outcome_reward":1.0}}"#,
                eu_traces[1].to_hex()
            ),
        ),
        (
            "/api/v1/media/image",
            format!(
                r#"{{"width":1,"height":1,"pixel_format":"gray8","pixels_b64":"AA==","trace_id":"{}"}}"#,
                eu_traces[3].to_hex()
            ),
        ),
    ];
    let mem_eu_body = format!(
        r#"{{"memory_id":"mem_lvl_eu","content":"hi","source_trace_id":"{}"}}"#,
        eu_traces[2].to_hex()
    );
    let mem_unreg_body =
        r#"{"memory_id":"mem_lvl_unreg","content":"hi","attributes":{"tenant_id":"us-other"}}"#;

    // Level 1:
    // - scores, rl_signals, media/image (and engine db.put_memory) use cache-only lookup -> 403/Err
    //   on cache miss (matching v1.12.0).
    // - HTTP POST /api/v1/memories skips the route-level geo check at level 1 -> 201 even for an
    //   unregistered tenant (matching v1.12.0 where store_memory_authorized had no geo gate).
    {
        let _lvl1 = ApplyLevelScope::enter(LEVEL_GEO_TRACE_TENANT_STORAGE_LOOKUP - 1);
        for (path, body) in &cache_only_http_cases {
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: (*path).into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.as_bytes().to_vec(),
                },
            );
            assert_eq!(
                resp.status,
                403,
                "level-1 geo gate on {path} must deny on cache miss like v1.12.0: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }

        let direct_mem = MemoryRecord::from_json(&json::parse(&mem_eu_body).unwrap()).unwrap();
        assert!(
            db.put_memory(direct_mem).is_err(),
            "level-1 db.put_memory must deny on cache miss like v1.12.0"
        );

        let resp_mem_unreg = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/memories".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: mem_unreg_body.as_bytes().to_vec(),
            },
        );
        assert_eq!(
            resp_mem_unreg.status,
            201,
            "level-1 HTTP POST /api/v1/memories must match v1.12.0 (no route geo gate): {}",
            String::from_utf8_lossy(&resp_mem_unreg.body)
        );
    }

    // Direct non-replicated HTTP writes (outside Multi-Raft apply): durable-storage trace-tenant
    // lookup on cache miss AND route-level geo-residency gate on POST /api/v1/memories are active.
    for (path, body) in &cache_only_http_cases {
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: (*path).into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            },
        );
        assert_eq!(
            resp.status,
            201,
            "direct write geo gate on {path} must resolve tenant from durable storage: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    let direct_unreg = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/memories".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: mem_unreg_body.as_bytes().to_vec(),
        },
    );
    assert_eq!(direct_unreg.status, 403);
    let direct_eu = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/memories".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: mem_eu_body.as_bytes().to_vec(),
        },
    );
    assert_eq!(direct_eu.status, 201);

    // Real Multi-Raft apply level 2 after restart (empty `trace_tenant_cache`): leader resolves
    // trace tenants authoritatively from durable storage at propose time, stamps them into
    // `resolved_trace_tenants`, and level-2 apply reads only the leader stamp. Unregistered
    // memory writes are refused with 403 without halting apply.
    drop(db);
    {
        use std::sync::Arc;
        use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
        let mr_db = Arc::new(open_geo_db(dir.0.as_path()));
        let raft_dir = TempDir::new("geo_all_four_mr_l2");
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            raft_dir.0.join("raft"),
            Arc::clone(&mr_db),
        ))
        .expect("open ShardRaftGroup");
        group.trigger_election().expect("elect leader");
        group.apply_committed().expect("apply election noop");
        assert!(
            group
                .maybe_propose_apply_level_adoption()
                .expect("propose level 2 adoption")
        );
        group.apply_committed().expect("apply adopt level 2");
        assert_eq!(group.status().unwrap().apply_level, APPLY_LEVEL_MAX);

        let mr_cases = [
            (
                "/api/v1/scores",
                format!(
                    r#"{{"trace_id":"{}","name":"acc_mr","value_num":0.9}}"#,
                    eu_traces[0].to_hex()
                ),
            ),
            (
                "/api/v1/rl/signals",
                format!(
                    r#"{{"signal_id":"rl_mr_l2","trace_id":"{}","outcome_reward":1.0}}"#,
                    eu_traces[1].to_hex()
                ),
            ),
            (
                "/api/v1/memories",
                format!(
                    r#"{{"memory_id":"mem_mr_l2_eu","content":"hi","source_trace_id":"{}"}}"#,
                    eu_traces[2].to_hex()
                ),
            ),
            (
                "/api/v1/media/image",
                format!(
                    r#"{{"width":1,"height":1,"pixel_format":"gray8","pixels_b64":"AA==","trace_id":"{}"}}"#,
                    eu_traces[3].to_hex()
                ),
            ),
        ];
        for (path, body) in &mr_cases {
            let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: (*path).into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            };
            let (idx, term, spans) = group
                .propose_cmd_local(cmd, None)
                .unwrap_or_else(|e| panic!("propose level-2 {path} failed: {e}"))
                .expect("leader accepted");
            let receipt = group
                .wait_for_commit(idx, term, spans, Duration::from_secs(5))
                .unwrap_or_else(|e| panic!("wait_for_commit level-2 {path} failed: {e}"));
            assert_eq!(
                receipt.http_status,
                Some(201),
                "real Multi-Raft level-2 {path} must succeed via leader-stamped trace tenant: {receipt:?}"
            );
        }

        // Unregistered memory at level 2 is refused cleanly (403) without halting apply.
        let unreg_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/memories".into(),
            query: String::new(),
            body_b64: trajectdb::codec::base64::base64_encode(mem_unreg_body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        };
        let unreg_res = group.propose_cmd_local(unreg_cmd, None);
        assert!(
            matches!(unreg_res, Err(trajectdb::DbError::PermissionDenied(_))),
            "level-2 unregistered memory must be refused with PermissionDenied: {unreg_res:?}"
        );
        assert!(group.status().unwrap().last_apply_error.is_none());
    }
}

// ============================================================================
// Test 10: Official Foxglove python-mcap fixture (0x0F DataEnd, 0x0A AttachmentIndex,
//          real linked-block LZ4 B.Indep=0 with cross-block back-references)
// ============================================================================

const OFFICIAL_MCAP_LZ4_LINKED_FIXTURE: &[u8] =
    include_bytes!("fixtures/official_mcap_v0_lz4_linked.mcap");

#[test]
fn official_writer_mcap_fixture_lz4_linked_and_spec_opcodes() {
    // 1. Verify the committed official python-mcap fixture contains spec 0x0F DataEnd,
    //    spec 0x0A AttachmentIndex, and a Chunk with LZ4 linked blocks (B.Indep == 0).
    assert_eq!(&OFFICIAL_MCAP_LZ4_LINKED_FIXTURE[..8], SPEC_MCAP_MAGIC);
    assert_eq!(
        &OFFICIAL_MCAP_LZ4_LINKED_FIXTURE[OFFICIAL_MCAP_LZ4_LINKED_FIXTURE.len() - 8..],
        SPEC_MCAP_MAGIC
    );
    let mut saw_0f = false;
    let mut saw_0a = false;
    let mut saw_linked_lz4 = false;
    let mut pos = 8usize;
    let body_end = OFFICIAL_MCAP_LZ4_LINKED_FIXTURE.len() - 8;
    while pos < body_end {
        let op = OFFICIAL_MCAP_LZ4_LINKED_FIXTURE[pos];
        pos += 1;
        let len = u64::from_le_bytes(
            OFFICIAL_MCAP_LZ4_LINKED_FIXTURE[pos..pos + 8]
                .try_into()
                .unwrap(),
        ) as usize;
        pos += 8;
        let body = &OFFICIAL_MCAP_LZ4_LINKED_FIXTURE[pos..pos + len];
        pos += len;
        if op == SPEC_OP_DATA_END {
            saw_0f = true;
        } else if op == SPEC_OP_ATTACHMENT_INDEX {
            saw_0a = true;
        } else if op == SPEC_OP_CHUNK {
            let comp_len = u32::from_le_bytes(body[28..32].try_into().unwrap()) as usize;
            let comp_name = std::str::from_utf8(&body[32..32 + comp_len]).unwrap();
            let rec_off = 32 + comp_len + 8;
            if comp_name == "lz4" && (body[rec_off + 4] & 0x20) == 0 {
                saw_linked_lz4 = true;
            }
        }
    }
    assert!(saw_0f, "official fixture must contain 0x0F DataEnd");
    assert!(saw_0a, "official fixture must contain 0x0A AttachmentIndex");
    assert!(
        saw_linked_lz4,
        "official fixture must contain LZ4 chunk with B.Indep == 0"
    );

    // 2. read_mcap and read_mcap_strict decode the official fixture cleanly.
    let ep_strict = read_mcap_strict(OFFICIAL_MCAP_LZ4_LINKED_FIXTURE)
        .expect("read_mcap_strict must decode official python-mcap linked-LZ4 fixture");
    let ep = read_mcap(OFFICIAL_MCAP_LZ4_LINKED_FIXTURE)
        .expect("read_mcap must decode official python-mcap linked-LZ4 fixture");
    assert!(
        ep_strict.header.library.starts_with("python-mcap"),
        "unexpected fixture library: {}",
        ep_strict.header.library
    );
    assert_eq!(ep_strict.messages.len(), 160);
    assert_eq!(ep.messages.len(), 160);
    assert_eq!(ep_strict.schemas.len(), 1);
    assert_eq!(ep_strict.channels.len(), 1);
    assert_eq!(ep_strict.chunks_read, 1);
    let stats = ep_strict.statistics.as_ref().expect("statistics present");
    assert_eq!(stats.message_count, 160);
    assert_eq!(stats.attachment_count, 1);
    let first_msg: JsonValue =
        json::parse(std::str::from_utf8(&ep_strict.messages[0].data).unwrap()).unwrap();
    let last_msg: JsonValue =
        json::parse(std::str::from_utf8(&ep_strict.messages[159].data).unwrap()).unwrap();
    assert_eq!(first_msg.get("step_index").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(last_msg.get("step_index").and_then(JsonValue::as_u64), Some(159));

    // 3. HTTP direct write, level-1 unstamped (500), level-2 (201), and real Multi-Raft shard (201).
    let dir = TempDir::new("official_mcap_fixture");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/x-mcap".into());

    let direct_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/robotics/mcap".into(),
            query: String::new(),
            headers: headers.clone(),
            body: OFFICIAL_MCAP_LZ4_LINKED_FIXTURE.to_vec(),
        },
    );
    assert_eq!(
        direct_resp.status,
        201,
        "direct HTTP ingest of official MCAP fixture must succeed: {}",
        String::from_utf8_lossy(&direct_resp.body)
    );

    {
        let _lvl1 = ApplyLevelScope::enter(LEVEL_MCAP_SPEC_DECODE - 1);
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: headers.clone(),
                body: OFFICIAL_MCAP_LZ4_LINKED_FIXTURE.to_vec(),
            },
        );
        assert_eq!(
            resp.status, 500,
            "unstamped level-1 apply must reject official linked-LZ4/0x0F fixture like v1.12.0"
        );
    }

    {
        let _lvl2 = ApplyLevelScope::enter(LEVEL_MCAP_SPEC_DECODE);
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: headers.clone(),
                body: OFFICIAL_MCAP_LZ4_LINKED_FIXTURE.to_vec(),
            },
        );
        assert_eq!(resp.status, 201);
    }

    {
        use std::sync::Arc;
        use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
        let mr_dir = TempDir::new("official_mcap_multiraft");
        let mr_db = Arc::new(TrajectDb::open(DbConfig::new(mr_dir.0.join("db"))).unwrap());
        let group = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            mr_dir.0.join("raft"),
            Arc::clone(&mr_db),
        ))
        .expect("open ShardRaftGroup");
        group.trigger_election().expect("elect leader");
        group.apply_committed().expect("apply noop");
        let mut req_headers = BTreeMap::new();
        req_headers.insert("content-type".into(), "application/x-mcap".into());
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/robotics/mcap".into(),
            query: String::new(),
            body_b64: trajectdb::codec::base64::base64_encode(OFFICIAL_MCAP_LZ4_LINKED_FIXTURE),
            headers: req_headers,
            auth_token: None,
            principal: None,
        };
        let (idx, term, span_count) = group
            .propose_cmd_local(cmd, None)
            .expect("propose official fixture")
            .expect("leader accepts proposal");
        group.apply_committed().expect("apply committed");
        let receipt = group
            .wait_for_commit(idx, term, span_count, Duration::from_secs(5))
            .expect("wait_for_commit");
        assert_eq!(receipt.http_status, Some(201));
    }
}

// ============================================================================
// Test 11: RL-signal tenant_scopes filter apply-level gate (level 1 vs level 2)
// ============================================================================

#[test]
fn rl_signal_tenant_scope_filter_respects_apply_level() {
    let dir = TempDir::new("rl_signal_scope_apply_level");
    let mut cfg = DbConfig::new(&dir.0).with_geo_default_deny_unregistered(true);
    cfg.region_id = Some("eu-west-1".into());
    let db = TrajectDb::open(cfg).expect("open geo db");
    let eu = RegionId::new("eu-west-1").unwrap();
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
    )
    .unwrap();

    // Ingest an EU-pinned span so trace_id is present in the in-memory trace tenant cache.
    let tid = TraceId::new_random();
    let mut attrs = BTreeMap::new();
    attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "eu_rl_root".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: now_unix_nanos(),
        end_ns: now_unix_nanos() + 1_000,
        attributes: attrs,
        ..Span::default()
    }])
    .unwrap();

    let make_principal = |scope: &str| AuthenticatedPrincipal {
        actor: "svc".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec![scope.to_string()],
        unscoped_single_tenant: false,
        auth_method: "test",
        forwarding_credential: None,
    };

    for (idx, marker) in ["*", "role:admin", "scope:write"].iter().enumerate() {
        let body = format!(
            r#"{{"signal_id":"sig_marker_{idx}","trace_id":"{}","outcome_reward":1.0}}"#,
            tid.to_hex()
        );
        let req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/rl/signals".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: body.into_bytes(),
        };

        // Level 1: preserves v1.12.0 behaviour — passes wildcard/role/scope marker directly to
        // put_rl_signal_for_tenant(marker), which fails geo-residency (403) because marker is
        // not a registered EU tenant.
        {
            let _lvl1 = ApplyLevelScope::enter(LEVEL_RL_SIGNAL_TENANT_SCOPE_FILTER - 1);
            let resp = handle_request_with_principal(&db, &req, make_principal(marker));
            assert_eq!(
                resp.status,
                403,
                "level-1 RL signal with tenant_scopes=['{marker}'] must pass marker to put_rl_signal_for_tenant like v1.12.0: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }

        // Level 2: filters wildcard/role/scope marker and falls back to trace tenant (eu-corp) -> 201.
        {
            let _lvl2 = ApplyLevelScope::enter(LEVEL_RL_SIGNAL_TENANT_SCOPE_FILTER);
            let resp = handle_request_with_principal(&db, &req, make_principal(marker));
            assert_eq!(
                resp.status,
                201,
                "level-2 RL signal with tenant_scopes=['{marker}'] must resolve trace tenant: {}",
                String::from_utf8_lossy(&resp.body)
            );
        }

        // Direct HTTP write (outside Multi-Raft apply): filters marker -> 201.
        let direct_resp = handle_request_with_principal(&db, &req, make_principal(marker));
        assert_eq!(
            direct_resp.status,
            201,
            "direct RL signal with tenant_scopes=['{marker}'] must resolve trace tenant: {}",
            String::from_utf8_lossy(&direct_resp.body)
        );
    }
}

// ============================================================================
// Test 12: SensorFrame WAL replay & follower WAL apply parity (unmarked legacy
//          vs marked strict positional-NaN)
// ============================================================================

#[test]
fn sensor_frame_wal_replay_preserves_level1_parity_and_level2_marker() {
    use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType, WriteAheadLog};

    let dir = TempDir::new("sensor_wal_replay_parity");
    let tid = TraceId::new_random();
    let unmarked_payload = format!(
        r#"{{"frame_id":"legacy_null","embodiment_id":"r0","episode_id":"ep_legacy_wal","trace_id":"{}","step_index":0,"timestamp_ns":1000,"joint_positions":[1.0,null,2.0],"ee_pose":[0.1,null,0.3,0,0,0,1]}}"#,
        tid.to_hex()
    );
    let marked_payload = format!(
        r#"{{"nan_positional":true,"frame_id":"strict_null","embodiment_id":"r0","episode_id":"ep_strict_wal","trace_id":"{}","step_index":0,"timestamp_ns":2000,"joint_positions":[1.0,null,2.0],"ee_pose":[0.1,null,0.3,0,0,0,1]}}"#,
        tid.to_hex()
    );

    // 1. Seed a DB with:
    //    - a level-1 HTTP frame whose numeric overflow (1e39) and string "NaN" serialize as null
    //      without a marker (exact v1.12.0 behaviour),
    //    - a direct/level-2 HTTP frame with positional null (stamped `"nan_positional":true`),
    //    - and raw WAL SensorFrame records (one unmarked `[1.0,null,2.0]`, one marked).
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        {
            let _lvl1 = ApplyLevelScope::enter(LEVEL_SENSOR_FRAME_NULL_ALIGNMENT - 1);
            let r_l1 = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/robotics/frames".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: br#"{"episode_id":"ep_l1_overflow","frame_id":"f_ovf","joint_positions":[1.0,1e39,2.0]}"#.to_vec(),
                },
            );
            assert_eq!(r_l1.status, 201);
        }
        let r_strict = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/frames".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: br#"{"episode_id":"ep_direct_null","frame_id":"f_dir","joint_positions":[1.0,null,2.0]}"#.to_vec(),
            },
        );
        assert_eq!(r_strict.status, 201);
    }

    // Append raw unmarked and marked SensorFrame records directly to the WAL before reopening.
    {
        let (mut wal, _, _) = WriteAheadLog::open(dir.0.join("wal"), 64 * 1024 * 1024, SyncMode::Always)
            .expect("open wal");
        wal.append(WalRecordType::SensorFrame, unmarked_payload.as_bytes())
            .expect("append unmarked sensor frame");
        wal.append(WalRecordType::SensorFrame, marked_payload.as_bytes())
            .expect("append marked sensor frame");
    }

    // 2. Reopen DB (triggering open-time WAL replay) and verify exact parity:
    //    - unmarked WAL record replays as `[1.0, 2.0]` (2 elements, identical to v1.12.0),
    //    - level-1 `1e39` overflow frame replays as `[1.0, 2.0]` (identical to v1.12.0),
    //    - marked WAL record and direct/level-2 frame keep `[1.0, null, 2.0]` (3 elements).
    let step0_field = |ep: &JsonValue, key: &str| -> Vec<JsonValue> {
        ep.get("steps")
            .and_then(JsonValue::as_array)
            .expect("steps array")[0]
            .get(key)
            .and_then(JsonValue::as_array)
            .expect("step field array")
            .to_vec()
    };
    let reopened = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    let legacy_ep = reopened.export_lerobot_episode("ep_legacy_wal").unwrap();
    let legacy_state = step0_field(&legacy_ep, "observation.state");
    assert_eq!(
        legacy_state,
        vec![JsonValue::Float(1.0), JsonValue::Float(2.0)],
        "unmarked WAL record must replay as [1.0, 2.0] matching v1.12.0"
    );
    let legacy_pose = step0_field(&legacy_ep, "observation.ee_pose");
    assert_eq!(legacy_pose[1], JsonValue::Float(0.0));

    let l1_ep = reopened.export_lerobot_episode("ep_l1_overflow").unwrap();
    let l1_state = step0_field(&l1_ep, "observation.state");
    assert_eq!(
        l1_state,
        vec![JsonValue::Float(1.0), JsonValue::Float(2.0)],
        "level-1 overflow frame must replay as [1.0, 2.0] matching v1.12.0"
    );

    for ep_name in ["ep_strict_wal", "ep_direct_null"] {
        let ep = reopened.export_lerobot_episode(ep_name).unwrap();
        let state = step0_field(&ep, "observation.state");
        assert_eq!(
            state,
            vec![JsonValue::Float(1.0), JsonValue::Null, JsonValue::Float(2.0)],
            "{ep_name} must preserve positional null across WAL replay"
        );
    }

    // 3. Follower WAL shipping (`apply_replicated_wal_entries`, where `in_replicated_apply()` is
    //    true) must ALSO preserve both behaviours identically!
    let follower_dir = TempDir::new("sensor_wal_follower_parity");
    let follower = TrajectDb::open(DbConfig::new(&follower_dir.0)).expect("open follower db");
    let entries = vec![
        WalEntry {
            lsn: 1,
            record_type: WalRecordType::SensorFrame,
            payload: unmarked_payload.into_bytes(),
        },
        WalEntry {
            lsn: 2,
            record_type: WalRecordType::SensorFrame,
            payload: marked_payload.into_bytes(),
        },
    ];
    assert_eq!(follower.apply_replicated_wal_entries(entries).unwrap(), 2);
    let f_legacy = follower.export_lerobot_episode("ep_legacy_wal").unwrap();
    assert_eq!(
        step0_field(&f_legacy, "observation.state"),
        vec![JsonValue::Float(1.0), JsonValue::Float(2.0)]
    );
    let f_strict = follower.export_lerobot_episode("ep_strict_wal").unwrap();
    assert_eq!(
        step0_field(&f_strict, "observation.state"),
        vec![JsonValue::Float(1.0), JsonValue::Null, JsonValue::Float(2.0)]
    );
}

// ============================================================================
// Test 13: Multi-Raft level-2 leader-stamped trace-tenant geo-residency
//          determinism across replicas (scores, RL signals, memories, media)
// ============================================================================

#[test]
fn multiraft_level2_geo_trace_tenant_stamping_is_replica_deterministic() {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Instant;
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
    };
    use trajectdb::cluster::raft::RaftRole;

    let free_addr = || {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = l.local_addr().unwrap().to_string();
        drop(l);
        addr
    };
    let open_eu_geo_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        let db = TrajectDb::open(cfg).expect("open geo db");
        let eu = RegionId::new("eu-west-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
        )
        .unwrap();
        Arc::new(db)
    };

    let dir = TempDir::new("multiraft_l2_geo_determinism");
    let addrs: Vec<(u64, String)> = vec![(1, free_addr()), (2, free_addr()), (3, free_addr())];
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();

    for &(node_id, ref addr) in &addrs {
        let node_dir = dir.0.join(format!("node_{node_id}"));
        let db_dir = dir.0.join(format!("db_{node_id}"));
        let db = open_eu_geo_db(&db_dir);
        let mut ncfg = MultiRaftNodeConfig::new(node_id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn cluster node");
        let peers: HashMap<u64, String> = addrs
            .iter()
            .filter(|&&(id, _)| id != node_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect();
        let mut scfg = ShardRaftConfig::new(
            0,
            node_id,
            node.addr().to_string(),
            peers,
            node_dir,
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        node.add_shard_with_config(scfg).expect("attach shard 0");
        nodes.push(node);
        dbs.push(db);
    }

    // Wait for leader election AND automatic level-2 adoption across all 3 replicas.
    let deadline = Instant::now() + Duration::from_secs(12);
    let leader_idx = loop {
        assert!(Instant::now() < deadline, "timed out waiting for level-2 leader");
        let mut found = None;
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
                && st.apply_level == APPLY_LEVEL_MAX
            {
                found = Some(i);
                break;
            }
        }
        if let Some(li) = found {
            break li;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader shard");
    let follower_indices: Vec<usize> = (0..nodes.len()).filter(|&i| i != leader_idx).collect();

    let mk_span = |tid: TraceId, org: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String(org.into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: attrs,
            ..Span::default()
        }
    };

    // Intentionally create divergent node-local state across leader vs followers:
    // - `eu_tid`: exists ONLY on the leader (followers have ZERO spans and empty cache for it,
    //   simulating detached cold segments / cache miss / S3 error on followers).
    // - `missing_tid`: absent on leader, but PRESENT and cached as `eu-corp` on BOTH followers!
    // - `deleted_tid`: ingested on leader (warming leader's `trace_tenant_cache` with `eu-corp`!)
    //   and then purged on leader while STILL cached as `eu-corp` on both followers!
    // - `contested_tid`: belongs to BOTH `eu-corp` and `us-corp` on leader, while followers only
    //   see `eu-corp`!
    let eu_tid = TraceId::new_random();
    let missing_tid = TraceId::new_random();
    let deleted_tid = TraceId::new_random();
    let contested_tid = TraceId::new_random();

    dbs[leader_idx]
        .ingest_spans(vec![
            mk_span(eu_tid, "eu-corp", "leader_eu"),
            mk_span(deleted_tid, "eu-corp", "leader_del"),
        ])
        .unwrap();
    dbs[leader_idx].flush().unwrap();
    dbs[leader_idx].purge_trace(&deleted_tid).unwrap();
    // Contested trace on leader: one eu-corp span + one us-corp span (written with US policy
    // bypassed only via direct span seed? Wait: use eu-corp + eu-corp-2 both pinned to eu-west-1
    // so both spans ingest cleanly in eu-west-1 while still contesting the trace across 2 tenants!).
    let eu_reg = RegionId::new("eu-west-1").unwrap();
    for db in &dbs {
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp-b", eu_reg.clone(), vec![eu_reg.clone()])
                .unwrap(),
        )
        .unwrap();
    }
    dbs[leader_idx]
        .ingest_spans(vec![
            mk_span(contested_tid, "eu-corp", "leader_c1"),
            mk_span(contested_tid, "eu-corp-b", "leader_c2"),
        ])
        .unwrap();
    dbs[leader_idx].flush().unwrap();

    for &fi in &follower_indices {
        dbs[fi]
            .ingest_spans(vec![
                mk_span(missing_tid, "eu-corp", "follower_stale_missing"),
                mk_span(deleted_tid, "eu-corp", "follower_stale_deleted"),
                mk_span(contested_tid, "eu-corp", "follower_uncontested"),
            ])
            .unwrap();
    }

    let propose_and_wait = |cmd: MultiRaftCmd| {
        let (idx, term, spans) = leader_group
            .propose_cmd_local(cmd, None)
            .expect("propose_cmd_local")
            .expect("leader accepted");
        let receipt = leader_group
            .wait_for_commit(idx, term, spans, Duration::from_secs(8))
            .expect("wait_for_commit");
        // Wait until all 3 replicas apply up to `receipt.index` without halting.
        let wait_dl = Instant::now() + Duration::from_secs(8);
        loop {
            let all_caught_up = nodes.iter().all(|n| {
                n.shard_status(0).is_ok_and(|st| {
                    assert!(
                        st.last_apply_error.is_none(),
                        "replica halted unexpectedly: {:?}",
                        st.last_apply_error
                    );
                    st.last_applied >= receipt.index
                })
            });
            if all_caught_up {
                break;
            }
            assert!(
                Instant::now() < wait_dl,
                "timed out waiting for replicas to apply index {}",
                receipt.index
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        receipt
    };

    let http_cmd = |path: &str, body: String| MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(body.as_bytes()),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };

    // 1. All 4 paths with `eu_tid` (known ONLY on leader, absent on followers!) MUST succeed on
    //    leader AND replicate + store identically on BOTH followers!
    let sc_eu = EvalScore {
        score_id: "sc_mr_eu".into(),
        trace_id: eu_tid,
        span_id: None,
        name: "acc".into(),
        value_num: Some(0.95),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };
    let _r_score_eu = propose_and_wait(MultiRaftCmd::IngestScoreBatch {
        fencing_term: 0,
        scores_json: JsonValue::Array(vec![sc_eu.to_json()]).to_canonical_string(),
        caller_role: None,
        tenant_scope: None,
    });

    let r_rl_eu = propose_and_wait(http_cmd(
        "/api/v1/rl/signals",
        format!(r#"{{"signal_id":"rl_mr_eu","trace_id":"{}","outcome_reward":1.0}}"#, eu_tid.to_hex()),
    ));
    assert_eq!(r_rl_eu.http_status, Some(201), "{r_rl_eu:?}");

    let r_mem_eu = propose_and_wait(http_cmd(
        "/api/v1/memories",
        format!(r#"{{"memory_id":"mem_mr_eu","content":"eu mem","source_trace_id":"{}"}}"#, eu_tid.to_hex()),
    ));
    assert_eq!(r_mem_eu.http_status, Some(201), "{r_mem_eu:?}");

    let r_img_eu = propose_and_wait(http_cmd(
        "/api/v1/media/image",
        format!(
            r#"{{"width":1,"height":1,"pixel_format":"gray8","pixels_b64":"AA==","trace_id":"{}"}}"#,
            eu_tid.to_hex()
        ),
    ));
    assert_eq!(r_img_eu.http_status, Some(201), "{r_img_eu:?}");

    // 2. Verify EVERY replica (leader AND both followers!) has the EXACT SAME stored rows for
    //    `eu_tid`, even though BOTH followers had ZERO spans and empty cache for `eu_tid`!
    for (idx, db) in dbs.iter().enumerate() {
        let scores = db.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
        let score_ids: Vec<String> = scores
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            score_ids,
            vec!["sc_mr_eu".to_string()],
            "replica {idx} diverged on scores: {score_ids:?}"
        );

        let rls = db.query("SELECT signal_id FROM rl_signals ORDER BY signal_id").unwrap();
        let rl_ids: Vec<String> = rls
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            rl_ids,
            vec!["rl_mr_eu".to_string()],
            "replica {idx} diverged on rl_signals: {rl_ids:?}"
        );

        let mems = db.query("SELECT memory_id FROM memories ORDER BY memory_id").unwrap();
        let mem_ids: Vec<String> = mems
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            mem_ids,
            vec!["mem_mr_eu".to_string()],
            "replica {idx} diverged on memories: {mem_ids:?}"
        );

        let media = db.query("SELECT trace_id FROM media_assets ORDER BY trace_id").unwrap();
        let media_tids: Vec<String> = media
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            media_tids,
            vec![eu_tid.to_hex()],
            "replica {idx} diverged on media_assets: {media_tids:?}"
        );
    }

    // 3. Verify level-2 geo-residency denials on:
    //    - untagged `POST /api/v1/memories {"memory_id":"m_no_tenant","content":"x"}` (empty tenant),
    //    - `missing_tid`, `deleted_tid` (leader had stale `trace_tenant_cache` before `purge_trace`),
    //      and `contested_tid` (followers only saw `eu-corp`) across all 4 paths!
    //    Leader MUST refuse every denied write cleanly with PermissionDenied (403) before the log,
    //    NO replica (leader OR follower!) may halt (`last_apply_error == None`), and subsequent
    //    allowed writes MUST commit and apply cleanly on ALL 3 replicas!
    let empty_mem_res = leader_group.propose_cmd_local(
        http_cmd(
            "/api/v1/memories",
            r#"{"memory_id":"m_no_tenant","content":"x"}"#.to_string(),
        ),
        None,
    );
    assert!(
        matches!(empty_mem_res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
        "untagged POST /api/v1/memories must be refused with geo_residency_violation: {empty_mem_res:?}"
    );

    for (tag, tid) in [
        ("missing", missing_tid),
        ("deleted", deleted_tid),
        ("contested", contested_tid),
    ] {
        let sc_deny = EvalScore {
            score_id: format!("sc_mr_{tag}"),
            trace_id: tid,
            span_id: None,
            name: "acc".into(),
            value_num: Some(0.1),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now_unix_nanos(),
            version_ns: now_unix_nanos(),
        };
        let sc_res = leader_group.propose_cmd_local(
            MultiRaftCmd::IngestScoreBatch {
                fencing_term: 0,
                scores_json: JsonValue::Array(vec![sc_deny.to_json()]).to_canonical_string(),
                caller_role: None,
                tenant_scope: None,
            },
            None,
        );
        assert!(
            matches!(sc_res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "IngestScoreBatch for {tag} must be refused with geo_residency_violation: {sc_res:?}"
        );

        let rl_res = leader_group.propose_cmd_local(
            http_cmd(
                "/api/v1/rl/signals",
                format!(
                    r#"{{"signal_id":"rl_mr_{tag}","trace_id":"{}","outcome_reward":0.5}}"#,
                    tid.to_hex()
                ),
            ),
            None,
        );
        assert!(
            matches!(rl_res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "RL signal for {tag} must be refused with geo_residency_violation: {rl_res:?}"
        );

        let mem_res = leader_group.propose_cmd_local(
            http_cmd(
                "/api/v1/memories",
                format!(
                    r#"{{"memory_id":"mem_mr_{tag}","content":"denied {tag}","source_trace_id":"{}"}}"#,
                    tid.to_hex()
                ),
            ),
            None,
        );
        assert!(
            matches!(mem_res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "memory for {tag} must be refused with geo_residency_violation: {mem_res:?}"
        );

        let img_res = leader_group.propose_cmd_local(
            http_cmd(
                "/api/v1/media/image",
                format!(
                    r#"{{"width":1,"height":1,"pixel_format":"gray8","pixels_b64":"AQ==","trace_id":"{}"}}"#,
                    tid.to_hex()
                ),
            ),
            None,
        );
        assert!(
            matches!(img_res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "media/image for {tag} must be refused with geo_residency_violation: {img_res:?}"
        );
    }

    // 4. Propose follow-up allowed writes AFTER all denials and wait via `propose_and_wait`
    //    (which asserts `last_apply_error.is_none()` AND `last_applied >= receipt.index` on
    //    EVERY replica in the 3-node shard!), proving ZERO followers halted!
    let followup_mem = propose_and_wait(http_cmd(
        "/api/v1/memories",
        format!(
            r#"{{"memory_id":"mem_mr_eu_after_denials","content":"healthy after denials","source_trace_id":"{}"}}"#,
            eu_tid.to_hex()
        ),
    ));
    assert_eq!(followup_mem.http_status, Some(201), "{followup_mem:?}");

    for (idx, n) in nodes.iter().enumerate() {
        let st = n.shard_status(0).expect("shard status");
        assert!(
            st.last_apply_error.is_none(),
            "replica {idx} halted after level-2 geo denials: {:?}",
            st.last_apply_error
        );
        assert!(
            st.last_applied >= followup_mem.index,
            "replica {idx} failed to advance past follow-up index {}: last_applied={}",
            followup_mem.index,
            st.last_applied
        );
    }

    for (idx, db) in dbs.iter().enumerate() {
        let scores = db.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
        let score_ids: Vec<String> = scores
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            score_ids,
            vec!["sc_mr_eu".to_string()],
            "replica {idx} stored a denied score: {score_ids:?}"
        );

        let rls = db.query("SELECT signal_id FROM rl_signals ORDER BY signal_id").unwrap();
        let rl_ids: Vec<String> = rls
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            rl_ids,
            vec!["rl_mr_eu".to_string()],
            "replica {idx} stored a denied rl_signal: {rl_ids:?}"
        );

        let mems = db.query("SELECT memory_id FROM memories ORDER BY memory_id").unwrap();
        let mem_ids: Vec<String> = mems
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            mem_ids,
            vec!["mem_mr_eu".to_string(), "mem_mr_eu_after_denials".to_string()],
            "replica {idx} diverged on memories: {mem_ids:?}"
        );

        let media = db.query("SELECT trace_id FROM media_assets ORDER BY trace_id").unwrap();
        let media_tids: Vec<String> = media
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            media_tids,
            vec![eu_tid.to_hex()],
            "replica {idx} stored a denied media asset: {media_tids:?}"
        );
    }

    for n in nodes {
        n.stop();
    }
}

// ============================================================================
// Test 14: Multi-Raft level-2 `/api/v1/branches/merge` and SQL `MERGE BRANCH`
//          stamp branch-eval trace tenants (using branch spans + storage)
// ============================================================================

#[test]
fn multiraft_level2_branch_merge_stamps_eval_trace_tenants() {
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::storage::branching::{BranchCatalog, MAIN_BRANCH};

    let dir = TempDir::new("multiraft_l2_branch_merge_geo");
    let db_dir = dir.0.join("db");
    let main_tid = TraceId::new_random();
    let http_branch_tid = TraceId::new_random();
    let sql_branch_tid = TraceId::new_random();
    let mcp_branch_tid = TraceId::new_random();
    let mig_branch_tid = TraceId::new_random();
    let ch_branch_tid = TraceId::new_random();
    let ch_param_branch_tid = TraceId::new_random();
    let rollback_branch_tid = TraceId::new_random();
    let missing_branch_tid = TraceId::new_random();

    let mk_eu_span = |tid: TraceId, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: attrs,
            ..Span::default()
        }
    };
    let mk_unscoped_eval = |score_id: &str, tid: TraceId| EvalScore {
        score_id: score_id.into(),
        trace_id: tid,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.95),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };

    let open_geo_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        TrajectDb::open(cfg).expect("open geo db")
    };

    // 1. Seed `main_tid` on `main` (flushed to storage) and create branches covering every
    //    replicated merge route: HTTP `/api/v1/branches/merge`, `ExecuteDdl` `MERGE BRANCH`,
    //    MCP `trajectdb_query_sql`, multi-statement `/api/v1/admin/migrations/record`, split
    //    ClickHouse `POST /`, plus a denied branch whose eval references an unresolved trace.
    {
        let db = open_geo_db(&db_dir);
        let eu = RegionId::new("eu-west-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![mk_eu_span(main_tid, "main_eu_span")])
            .unwrap();
        db.flush().unwrap();
        for name in [
            "exp_http",
            "exp_sql",
            "exp_mcp_sql",
            "exp_mig",
            "exp_ch_split",
            "exp_ch_param",
            "exp_rollback",
            "exp_denied",
        ] {
            db.create_branch(name, Some(MAIN_BRANCH), "eu-corp", name)
                .unwrap();
        }
    }

    // Write branch overlay spans + unscoped eval scores into the branch catalog before reopen.
    {
        let cat = BranchCatalog::open(&db_dir, None).expect("open branch catalog");
        cat.write_span_to_branch("exp_http", "eu-corp", mk_eu_span(http_branch_tid, "br_http"))
            .unwrap();
        cat.write_eval_to_branch(
            "exp_http",
            "eu-corp",
            mk_unscoped_eval("sc_br_http_overlay", http_branch_tid),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "exp_http",
            "eu-corp",
            mk_unscoped_eval("sc_br_http_main", main_tid),
        )
        .unwrap();

        cat.write_span_to_branch("exp_sql", "eu-corp", mk_eu_span(sql_branch_tid, "br_sql"))
            .unwrap();
        cat.write_eval_to_branch(
            "exp_sql",
            "eu-corp",
            mk_unscoped_eval("sc_br_sql_overlay", sql_branch_tid),
        )
        .unwrap();

        cat.write_span_to_branch(
            "exp_mcp_sql",
            "eu-corp",
            mk_eu_span(mcp_branch_tid, "br_mcp_sql"),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "exp_mcp_sql",
            "eu-corp",
            mk_unscoped_eval("sc_br_mcp_sql", mcp_branch_tid),
        )
        .unwrap();

        cat.write_span_to_branch("exp_mig", "eu-corp", mk_eu_span(mig_branch_tid, "br_mig"))
            .unwrap();
        cat.write_eval_to_branch(
            "exp_mig",
            "eu-corp",
            mk_unscoped_eval("sc_br_mig", mig_branch_tid),
        )
        .unwrap();

        cat.write_span_to_branch(
            "exp_ch_split",
            "eu-corp",
            mk_eu_span(ch_branch_tid, "br_ch_split"),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "exp_ch_split",
            "eu-corp",
            mk_unscoped_eval("sc_br_ch_split", ch_branch_tid),
        )
        .unwrap();

        cat.write_span_to_branch(
            "exp_ch_param",
            "eu-corp",
            mk_eu_span(ch_param_branch_tid, "br_ch_param"),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "exp_ch_param",
            "eu-corp",
            mk_unscoped_eval("sc_br_ch_param", ch_param_branch_tid),
        )
        .unwrap();

        cat.write_span_to_branch(
            "exp_rollback",
            "eu-corp",
            mk_eu_span(rollback_branch_tid, "br_rollback"),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "exp_rollback",
            "eu-corp",
            mk_unscoped_eval("sc_br_rollback", rollback_branch_tid),
        )
        .unwrap();

        // Denied branch: unscoped eval referencing a trace with NO spans anywhere!
        cat.write_eval_to_branch(
            "exp_denied",
            "eu-corp",
            mk_unscoped_eval("sc_br_denied", missing_branch_tid),
        )
        .unwrap();
    }

    // 2. Reopen DB (empty `trace_tenant_cache`) and open a real Multi-Raft shard at apply level 2.
    let db = Arc::new(open_geo_db(&db_dir));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.0.join("raft"),
        Arc::clone(&db),
    ))
    .expect("open ShardRaftGroup");
    group.trigger_election().expect("elect leader");
    group.apply_committed().expect("apply election noop");
    assert!(
        group
            .maybe_propose_apply_level_adoption()
            .expect("propose level 2 adoption")
    );
    group.apply_committed().expect("apply adopt level 2");
    assert_eq!(group.status().unwrap().apply_level, APPLY_LEVEL_MAX);

    // 3. Merge `exp_http` via replicated HTTP `POST /api/v1/branches/merge`.
    let http_merge = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/branches/merge".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"source":"exp_http","target":"main","tenant_id":"eu-corp","policy":"source_wins"}"#,
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(http_merge, None)
        .expect("propose HTTP branch merge")
        .expect("leader accepted");
    let http_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit HTTP branch merge");
    assert_eq!(
        http_rec.http_status,
        Some(200),
        "level-2 HTTP branch merge must succeed with stamped eval trace tenants: {http_rec:?}"
    );

    // 4. Merge `exp_sql` via replicated `ExecuteDdl` (`MERGE BRANCH ...`).
    let (idx, term, spans) = group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "MERGE BRANCH exp_sql INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp'".into(),
                None,
            ),
            None,
        )
        .expect("propose SQL MERGE BRANCH")
        .expect("leader accepted");
    group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit SQL MERGE BRANCH");

    // 5. Merge `exp_mcp_sql` via MCP `tools/call` `trajectdb_query_sql`.
    let mcp_sql_merge = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/mcp".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"MERGE BRANCH exp_mcp_sql INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp'"}}}"#,
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(mcp_sql_merge, None)
        .expect("propose MCP trajectdb_query_sql MERGE BRANCH")
        .expect("leader accepted");
    let mcp_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit MCP MERGE BRANCH");
    assert_eq!(mcp_rec.http_status, Some(200), "{mcp_rec:?}");
    let mcp_body = String::from_utf8(
        trajectdb::codec::base64::base64_decode(mcp_rec.http_body_b64.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    assert!(
        !mcp_body.contains("\"isError\":true"),
        "MCP trajectdb_query_sql MERGE BRANCH must succeed: {mcp_body}"
    );

    // 6. Merge `exp_mig` via multi-statement `POST /api/v1/admin/migrations/record` `sql`.
    let mig_merge = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/admin/migrations/record".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"version":"v999_merge_branch","description":"multi stmt branch merge","sql":"CREATE TABLE IF NOT EXISTS mig_branch_marker (id Int64) ENGINE = MergeTree ORDER BY id; MERGE BRANCH exp_mig INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp'"}"#,
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(mig_merge, None)
        .expect("propose multi-statement migrations/record MERGE BRANCH")
        .expect("leader accepted");
    let mig_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit migrations/record MERGE BRANCH");
    assert!(
        matches!(mig_rec.http_status, Some(200 | 201)),
        "multi-statement migrations/record MERGE BRANCH must succeed: {mig_rec:?}"
    );

    // 7. Merge `exp_ch_split` via ClickHouse `POST /` split across `query` param + HTTP body
    //    (with a trailing `FORMAT JSONEachRow` clause).
    let ch_split_merge = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/".into(),
        query: "query=MERGE%20BRANCH%20exp_ch_split".into(),
        body_b64: trajectdb::codec::base64::base64_encode(
            b"INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp' FORMAT JSONEachRow",
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(ch_split_merge, None)
        .expect("propose split ClickHouse POST / MERGE BRANCH")
        .expect("leader accepted");
    let ch_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit split ClickHouse MERGE BRANCH");
    assert_eq!(
        ch_rec.http_status,
        Some(200),
        "split ClickHouse POST / MERGE BRANCH must succeed: {ch_rec:?}"
    );

    // 7b. Merge `exp_ch_param` via parameterized ClickHouse `POST /` with `param_b` & `param_t`.
    let ch_param_merge = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/".into(),
        query: "query=MERGE%20BRANCH%20%7Bb:String%7D%20INTO%20main%20WITH%20CONFLICT%20SOURCE_WINS%20TENANT%20%7Bt:String%7D&param_b=exp_ch_param&param_t=eu-corp".into(),
        body_b64: String::new(),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(ch_param_merge, None)
        .expect("propose parameterized ClickHouse POST / MERGE BRANCH")
        .expect("leader accepted");
    let ch_param_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit parameterized ClickHouse MERGE BRANCH");
    assert_eq!(
        ch_param_rec.http_status,
        Some(200),
        "parameterized ClickHouse POST / MERGE BRANCH must succeed: {ch_param_rec:?}"
    );

    // 7c. Merge `exp_rollback` via `POST /api/v1/admin/migrations/rollback` `inverse_sqls`.
    let rec_dummy = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/admin/migrations/record".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"version":"v998_rb_branch","description":"dummy before rollback","statements":["CREATE TABLE IF NOT EXISTS mig_rb_dummy (id Int64) ENGINE = MergeTree ORDER BY id"]}"#,
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(rec_dummy, None)
        .expect("propose dummy migration record")
        .expect("leader accepted");
    let dummy_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit dummy migration");
    assert!(matches!(dummy_rec.http_status, Some(200 | 201)), "{dummy_rec:?}");

    let rb_merge = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/admin/migrations/rollback".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"version":"v998_rb_branch","inverse_sqls":["MERGE BRANCH exp_rollback INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp'"]}"#,
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(rb_merge, None)
        .expect("propose migrations/rollback MERGE BRANCH")
        .expect("leader accepted");
    let rb_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("wait_for_commit migrations/rollback MERGE BRANCH");
    assert_eq!(
        rb_rec.http_status,
        Some(200),
        "migrations/rollback inverse_sqls MERGE BRANCH must succeed: {rb_rec:?}"
    );

    // 8. Denied branch merge (`exp_denied` holds an eval for an unresolved trace) MUST be
    //    refused at leader propose time BEFORE entering the Raft log across REST, ExecuteDdl,
    //    and MCP `trajectdb_query_sql`!
    let log_len_before = group.status().unwrap().log_len;
    for (label, cmd) in [
        (
            "REST /api/v1/branches/merge",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/branches/merge".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"source":"exp_denied","target":"main","tenant_id":"eu-corp","policy":"source_wins"}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ExecuteDdl MERGE BRANCH",
            MultiRaftCmd::execute_ddl(
                0,
                "MERGE BRANCH exp_denied INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp'"
                    .into(),
                None,
            ),
        ),
        (
            "MCP trajectdb_query_sql MERGE BRANCH",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"MERGE BRANCH exp_denied INTO main WITH CONFLICT SOURCE_WINS TENANT 'eu-corp'"}}}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "Parameterized ClickHouse POST / MERGE BRANCH",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "query=MERGE%20BRANCH%20%7Bb:String%7D%20INTO%20main%20TENANT%20%7Bt:String%7D&param_b=exp_denied&param_t=eu-corp".into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "POST /api/v1/admin/migrations/rollback inverse_sqls MERGE BRANCH",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/rollback".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"version":"v999_merge_branch","inverse_sqls":["MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'"]}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
    ] {
        let res = group.propose_cmd_local(cmd, None);
        assert!(
            matches!(res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "{label} for unresolved branch eval must be refused before Raft log: {res:?}"
        );
    }
    // `migrations/record` with `down` is already refused before the Raft log on Multi-Raft shards.
    let down_res = group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/admin/migrations/record".into(),
            query: String::new(),
            body_b64: trajectdb::codec::base64::base64_encode(
                br#"{"version":"v997_down_denied","description":"denied down","statements":["CREATE TABLE IF NOT EXISTS mig_down_t (id Int64) ENGINE = MergeTree ORDER BY id"],"down":["MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'"]}"#,
            ),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        },
        None,
    );
    assert!(
        down_res.is_err(),
        "migrations/record with down MERGE BRANCH must be refused before Raft log: {down_res:?}"
    );
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before,
        "denied branch merges must not append to the Raft log"
    );

    assert!(group.status().unwrap().last_apply_error.is_none());
    let scores = db.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
    let score_ids: Vec<String> = scores
        .rows
        .iter()
        .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
        .collect();
    assert_eq!(
        score_ids,
        vec![
            "sc_br_ch_param".to_string(),
            "sc_br_ch_split".to_string(),
            "sc_br_http_main".to_string(),
            "sc_br_http_overlay".to_string(),
            "sc_br_mcp_sql".to_string(),
            "sc_br_mig".to_string(),
            "sc_br_rollback".to_string(),
            "sc_br_sql_overlay".to_string(),
        ],
        "all allowed merged branch eval scores must be stored on main at apply level 2: {score_ids:?}"
    );
}

// ============================================================================
// Test 15: Level-2 leader pre-log geo-residency precheck for annotations,
//          ClickHouse INSERT INTO scores, and RLS-scoped /api/v1/scores
// ============================================================================

#[test]
fn multiraft_level2_geo_precheck_refuses_annotations_ch_scores_and_rls_scores_before_log() {
    use std::collections::HashSet;
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::security::{RlsPolicy, RoleDef};

    let dir = TempDir::new("multiraft_l2_geo_precheck_all_routes");
    let db_dir = dir.0.join("db");
    let eu_tid = TraceId::new_random();
    let us_tid = TraceId::new_random();
    let missing_tid = TraceId::new_random();

    let open_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        cfg.api_keys = vec!["admin-secret-key".into()];
        TrajectDb::open(cfg).expect("open geo auth db")
    };

    {
        let db = open_db(&db_dir);
        let eu = RegionId::new("eu-west-1").unwrap();
        let us = RegionId::new("us-east-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        // Temporarily allow `us-other` in `eu-west-1` to seed a durable span visible to
        // `rls_us_role`, then pin `us-other` strictly to `us-east-1` so score writes pass strict
        // trace-RLS (`LEVEL_STRICT_SCORE_TRACE_RLS`) and hit the level-2 geo residency pre-check.
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("us-other", us.clone(), vec![us.clone(), eu.clone()])
                .unwrap(),
        )
        .unwrap();
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
        let mut us_attrs = BTreeMap::new();
        us_attrs.insert("project_id".into(), JsonValue::String("us-other".into()));
        db.ingest_spans(vec![
            Span {
                trace_id: eu_tid,
                span_id: SpanId::new_random(),
                name: "eu_root".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: now_unix_nanos(),
                end_ns: now_unix_nanos() + 1_000,
                attributes: attrs,
                ..Span::default()
            },
            Span {
                trace_id: us_tid,
                span_id: SpanId::new_random(),
                name: "us_root".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: now_unix_nanos(),
                end_ns: now_unix_nanos() + 1_000,
                attributes: us_attrs,
                ..Span::default()
            },
        ])
        .unwrap();
        db.flush().unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("us-other", us.clone(), vec![us]).unwrap(),
        )
        .unwrap();

        // Role 1: RLS-scoped to forbidden tenant `us-other`.
        db.create_role(RoleDef {
            role_name: "rls_us_role".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key-rls-us".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_rls_us_scores".into(),
            role_name: "rls_us_role".into(),
            table_name: "scores".into(),
            filter_column: "project_id".into(),
            filter_value: "us-other".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        // Role 2: RLS-scoped to non-tenant column `name = 'acc'` (leaves tenant empty on missing_tid).
        db.create_role(RoleDef {
            role_name: "rls_name_role".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key-rls-name".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_rls_name_scores".into(),
            role_name: "rls_name_role".into(),
            table_name: "scores".into(),
            filter_column: "name".into(),
            filter_value: "acc".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        // Role 3: RLS-scoped to allowed tenant `eu-corp`.
        db.create_role(RoleDef {
            role_name: "rls_eu_role".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key-rls-eu".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_rls_eu_scores".into(),
            role_name: "rls_eu_role".into(),
            table_name: "scores".into(),
            filter_column: "org_id".into(),
            filter_value: "eu-corp".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    // Reopen DB (empty `trace_tenant_cache`) and open a Multi-Raft shard at apply level 2.
    let db = Arc::new(open_db(&db_dir));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.0.join("raft"),
        Arc::clone(&db),
    ))
    .expect("open ShardRaftGroup");
    group.trigger_election().expect("elect leader");
    group.apply_committed().expect("apply election noop");
    assert!(group.maybe_propose_apply_level_adoption().expect("adopt l2"));
    group.apply_committed().expect("apply adopt l2");
    assert_eq!(group.status().unwrap().apply_level, APPLY_LEVEL_MAX);

    let mk_cmd = |path: &str, query: &str, body: &str, token: &str| {
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: path.into(),
            query: query.into(),
            body_b64: trajectdb::codec::base64::base64_encode(body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: Some(token.into()),
            principal: None,
        }
    };

    // 1. Denied writes MUST be refused BEFORE entering the Raft log (log_len unchanged!).
    let log_len_before = group.status().unwrap().log_len;
    for (label, cmd) in [
        (
            "POST /api/v1/annotations (unresolved trace)",
            mk_cmd(
                "/api/v1/annotations",
                "",
                &format!(r#"{{"trace_id":"{}","name":"human_review","score":0.8}}"#, missing_tid.to_hex()),
                "admin-secret-key",
            ),
        ),
        (
            "ClickHouse POST / INSERT INTO scores (unresolved trace)",
            mk_cmd(
                "/",
                "query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
                &format!(r#"{{"score_id":"ch_deny","trace_id":"{}","name":"acc","value_num":0.5}}"#, missing_tid.to_hex()),
                "admin-secret-key",
            ),
        ),
        (
            "POST /api/v1/scores (RLS forbidden tenant us-other)",
            mk_cmd(
                "/api/v1/scores",
                "",
                &format!(r#"{{"score_id":"rls_us_deny","trace_id":"{}","name":"acc","value_num":0.5}}"#, us_tid.to_hex()),
                "key-rls-us",
            ),
        ),
        (
            "POST /api/v1/scores (RLS non-tenant filter + unresolved trace)",
            mk_cmd(
                "/api/v1/scores",
                "",
                &format!(r#"{{"score_id":"rls_name_deny","trace_id":"{}","name":"acc","value_num":0.5}}"#, missing_tid.to_hex()),
                "key-rls-name",
            ),
        ),
    ] {
        let res = group.propose_cmd_local(cmd, None);
        assert!(
            matches!(res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "{label} must be refused before Raft log with geo_residency_violation: {res:?}"
        );
    }
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before,
        "denied annotations / ClickHouse scores / RLS scores must not append to the Raft log"
    );

    // 2. Allowed writes on the exact same routes MUST succeed via leader stamping / RLS!
    for (label, cmd, expected_statuses) in [
        (
            "POST /api/v1/annotations (EU trace)",
            mk_cmd(
                "/api/v1/annotations",
                "",
                &format!(r#"{{"annotation_id":"ann_eu_ok","trace_id":"{}","name":"human_review","score":0.9}}"#, eu_tid.to_hex()),
                "admin-secret-key",
            ),
            vec![200u16, 201],
        ),
        (
            "ClickHouse POST / INSERT INTO scores (EU trace)",
            mk_cmd(
                "/",
                "query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
                &format!(r#"{{"score_id":"ch_eu_ok","trace_id":"{}","name":"acc","value_num":0.95}}"#, eu_tid.to_hex()),
                "admin-secret-key",
            ),
            vec![200u16],
        ),
        (
            "POST /api/v1/scores (RLS allowed tenant eu-corp on EU trace)",
            mk_cmd(
                "/api/v1/scores",
                "",
                &format!(r#"{{"score_id":"rls_eu_ok","trace_id":"{}","name":"acc","value_num":0.85}}"#, eu_tid.to_hex()),
                "key-rls-eu",
            ),
            vec![201u16],
        ),
    ] {
        let (idx, term, spans) = group
            .propose_cmd_local(cmd, None)
            .unwrap_or_else(|e| panic!("{label} propose failed: {e}"))
            .expect("leader accepted");
        let rec = group
            .wait_for_commit(idx, term, spans, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{label} wait_for_commit failed: {e}"));
        assert!(
            rec.http_status.is_some_and(|s| expected_statuses.contains(&s)),
            "{label} expected one of {expected_statuses:?}, got {rec:?}"
        );
    }

    assert!(group.status().unwrap().last_apply_error.is_none());
    let scores = db.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
    let score_ids: Vec<String> = scores
        .rows
        .iter()
        .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
        .collect();
    assert_eq!(
        score_ids,
        vec![
            "ann_eu_ok".to_string(),
            "ch_eu_ok".to_string(),
            "rls_eu_ok".to_string(),
        ],
        "expected only the 3 allowed scores: {score_ids:?}"
    );
}

// ============================================================================
// Test 16: Level-2 3-node branch re-merge skips already-merged spans whose org
//          was later re-pinned away from this region (exact v1.12.0 parity)
// ============================================================================

#[test]
fn multiraft_level2_branch_remerge_skips_already_merged_re_pinned_org_spans() {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Instant;
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
    };
    use trajectdb::cluster::raft::RaftRole;

    let free_addr = || {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = l.local_addr().unwrap().to_string();
        drop(l);
        addr
    };
    let us_reg = RegionId::new("us-east-1").unwrap();
    let eu_reg = RegionId::new("eu-west-1").unwrap();

    let dir = TempDir::new("multiraft_l2_branch_remerge_repin");
    let addrs: Vec<(u64, String)> = vec![(1, free_addr()), (2, free_addr()), (3, free_addr())];
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();

    for &(node_id, ref addr) in &addrs {
        let node_dir = dir.0.join(format!("node_{node_id}"));
        let db_dir = dir.0.join(format!("db_{node_id}"));
        let mut cfg = DbConfig::new(&db_dir).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("us-east-1".into());
        let db = Arc::new(TrajectDb::open(cfg).expect("open geo db"));
        // Initially BOTH `us_co` and `eu_bank` are allowed in `us-east-1`.
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("us_co", us_reg.clone(), vec![us_reg.clone()])
                .unwrap(),
        )
        .unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned(
                "eu_bank",
                us_reg.clone(),
                vec![us_reg.clone(), eu_reg.clone()],
            )
            .unwrap(),
        )
        .unwrap();

        let mut ncfg = MultiRaftNodeConfig::new(node_id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn cluster node");
        let peers: HashMap<u64, String> = addrs
            .iter()
            .filter(|&&(id, _)| id != node_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect();
        let mut scfg = ShardRaftConfig::new(
            0,
            node_id,
            node.addr().to_string(),
            peers,
            node_dir,
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        node.add_shard_with_config(scfg).expect("attach shard 0");
        nodes.push(node);
        dbs.push(db);
    }

    let deadline = Instant::now() + Duration::from_secs(12);
    let leader_idx = loop {
        assert!(Instant::now() < deadline, "timed out waiting for level-2 leader");
        if let Some(i) = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.apply_level == APPLY_LEVEL_MAX)
        }) {
            break i;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader shard");

    let propose_and_wait = |path: &str, query: &str, body: String| {
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: path.into(),
            query: query.into(),
            body_b64: trajectdb::codec::base64::base64_encode(body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        };
        let (idx, term, spans) = leader_group
            .propose_cmd_local(cmd, None)
            .unwrap_or_else(|e| panic!("propose {path} failed: {e}"))
            .expect("leader accepted");
        let receipt = leader_group
            .wait_for_commit(idx, term, spans, Duration::from_secs(8))
            .expect("wait_for_commit");
        let wait_dl = Instant::now() + Duration::from_secs(8);
        loop {
            if nodes.iter().all(|n| {
                n.shard_status(0).is_ok_and(|st| {
                    assert!(
                        st.last_apply_error.is_none(),
                        "replica halted: {:?}",
                        st.last_apply_error
                    );
                    st.last_applied >= receipt.index
                })
            }) {
                break;
            }
            assert!(Instant::now() < wait_dl, "replicas timed out at {}", receipt.index);
            std::thread::sleep(Duration::from_millis(20));
        }
        receipt
    };

    // 1. Create branch `exp_remerge` under tenant "default" and write both `us_co` and `eu_bank`
    //    spans while both orgs are allowed in `us-east-1`.
    let r_br = propose_and_wait(
        "/api/v1/branches",
        "",
        r#"{"name":"exp_remerge","parent":"main","tenant_id":"default"}"#.into(),
    );
    assert!(matches!(r_br.http_status, Some(200 | 201)), "{r_br:?}");

    let t_us1 = TraceId::new_random();
    let t_eu = TraceId::new_random();
    let r_w1 = propose_and_wait(
        "/api/v1/spans",
        "branch=exp_remerge&tenant=default",
        format!(
            r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"us_span_1","kind":"LLM","status":"OK","start_ns":1000,"end_ns":2000,"attributes":{{"org_id":"us_co"}}}},{{"trace_id":"{}","span_id":"{}","name":"eu_span_1","kind":"LLM","status":"OK","start_ns":1000,"end_ns":2000,"attributes":{{"org_id":"eu_bank"}}}}]}}"#,
            t_us1.to_hex(),
            SpanId::new_random().to_hex(),
            t_eu.to_hex(),
            SpanId::new_random().to_hex()
        ),
    );
    assert!(matches!(r_w1.http_status, Some(200 | 201)), "{r_w1:?}");

    // 2. Merge #1 into `main` while both orgs are allowed.
    let r_m1 = propose_and_wait(
        "/api/v1/branches/merge",
        "",
        r#"{"source":"exp_remerge","target":"main","tenant_id":"default","policy":"source_wins"}"#
            .into(),
    );
    assert_eq!(r_m1.http_status, Some(200), "{r_m1:?}");

    // 3. Admin pins `eu_bank` AWAY from `us-east-1` (strict pinned to `eu-west-1` only) on all
    //    3 nodes!
    for db in &dbs {
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu_bank", eu_reg.clone(), vec![eu_reg.clone()])
                .unwrap(),
        )
        .unwrap();
    }

    // 4. Write a new allowed `us_co` span to `exp_remerge` and re-merge `exp_remerge` into `main`.
    //    `eu_span_1` was ALREADY merged in Merge #1, so Phase-1 staging stages ONLY `us_span_2`.
    //    Level-2 precheck MUST allow Merge #2 across all 3 replicas (exact v1.12.0 parity)!
    let t_us2 = TraceId::new_random();
    let r_w2 = propose_and_wait(
        "/api/v1/spans",
        "branch=exp_remerge&tenant=default",
        format!(
            r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"us_span_2","kind":"LLM","status":"OK","start_ns":3000,"end_ns":4000,"attributes":{{"org_id":"us_co"}}}}]}}"#,
            t_us2.to_hex(),
            SpanId::new_random().to_hex()
        ),
    );
    assert!(matches!(r_w2.http_status, Some(200 | 201)), "{r_w2:?}");

    let r_m2 = propose_and_wait(
        "/api/v1/branches/merge",
        "",
        r#"{"source":"exp_remerge","target":"main","tenant_id":"default","policy":"source_wins"}"#
            .into(),
    );
    assert_eq!(
        r_m2.http_status,
        Some(200),
        "level-2 branch re-merge must skip already-merged re-pinned org spans: {r_m2:?}"
    );

    // Verify all 3 replicas converged cleanly with `us_span_2` on `main` and ZERO halts!
    for (idx, db) in dbs.iter().enumerate() {
        let q = db
            .query("SELECT name FROM spans WHERE name IN ('us_span_1','eu_span_1','us_span_2') ORDER BY name")
            .unwrap();
        let names: Vec<String> = q
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            names,
            vec![
                "eu_span_1".to_string(),
                "us_span_1".to_string(),
                "us_span_2".to_string(),
            ],
            "replica {idx} diverged after re-merge: {names:?}"
        );
    }

    for n in nodes {
        n.stop();
    }
}

// ============================================================================
// Test 17: Level-2 ClickHouse-dialect escaped branch names, chained merges in
//          one request (`a -> b; b -> main`), and exact migration JSON parity
// ============================================================================

#[test]
fn multiraft_level2_chained_branch_merge_and_clickhouse_dialect_precheck() {
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};

    use trajectdb::storage::branching::{BranchCatalog, MAIN_BRANCH};

    let dir = TempDir::new("multiraft_l2_chained_branch_and_ch_dialect");
    let db_dir = dir.0.join("db");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let open_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        TrajectDb::open(cfg).expect("open geo db")
    };

    let ok_tid = TraceId::new_random();
    let denied_tid = TraceId::new_random();
    let chain_forbid_tid = TraceId::new_random();

    let mk_span = |tid: TraceId, name: &str, org: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String(org.into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: attrs,
            ..Span::default()
        }
    };
    let mk_unscoped_eval = |score_id: &str, tid: TraceId| EvalScore {
        score_id: score_id.into(),
        trace_id: tid,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.92),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };

    {
        let db = open_db(&db_dir);
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        // Temporarily allow `us-repin` in `eu-west-1` while populating `chain_a`, then re-pin
        // `us-repin` strictly to `us-east-1` before opening the shard.
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("us-repin", eu.clone(), vec![eu.clone(), us.clone()])
                .unwrap(),
        )
        .unwrap();
        for name in ["exp_ok", "exp_denied", "chain_a", "chain_b"] {
            db.create_branch(name, Some(MAIN_BRANCH), "eu-corp", name)
                .unwrap();
        }
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("us-repin", us.clone(), vec![us]).unwrap(),
        )
        .unwrap();
        db.flush().unwrap();
    }
    {
        let cat = BranchCatalog::open(&db_dir, None).expect("open branch catalog");
        cat.write_span_to_branch("exp_ok", "eu-corp", mk_span(ok_tid, "sp_ok", "eu-corp"))
            .unwrap();
        cat.write_eval_to_branch("exp_ok", "eu-corp", mk_unscoped_eval("sc_esc_ok", ok_tid))
            .unwrap();
        cat.write_eval_to_branch(
            "exp_denied",
            "eu-corp",
            mk_unscoped_eval("sc_esc_denied", denied_tid),
        )
        .unwrap();

        // Populate `chain_a` with a span belonging to `us-repin` (now re-pinned away from
        // `eu-west-1`!). `chain_b` itself is empty.
        cat.write_span_to_branch(
            "chain_a",
            "eu-corp",
            mk_span(chain_forbid_tid, "sp_chain_forbid", "us-repin"),
        )
        .unwrap();
    }

    // Reopen DB (empty trace_tenant_cache) and open a Multi-Raft shard at apply level 2.
    let db = Arc::new(open_db(&db_dir));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.0.join("raft"),
        Arc::clone(&db),
    ))
    .expect("open ShardRaftGroup");
    group.trigger_election().expect("elect leader");
    group.apply_committed().expect("apply election noop");
    assert!(group.maybe_propose_apply_level_adoption().expect("adopt l2"));
    group.apply_committed().expect("apply adopt l2");
    assert_eq!(group.status().unwrap().apply_level, APPLY_LEVEL_MAX);

    // 1. Pre-record an applied migration `v_already_applied` so we can verify re-sending that
    //    exact version + checksum skips precheck and returns HTTP 200 idempotently.
    let applied_body = r#"{"version":"v_already_applied","checksum":"aabbccdd","statements":[]}"#;
    let (idx, term, spans) = group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(applied_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
            None,
        )
        .expect("propose v_already_applied")
        .expect("leader accepted");
    let rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("commit v_already_applied");
    assert_eq!(rec.http_status, Some(200), "{rec:?}");

    // 2. ClickHouse-dialect escaped branch name `'exp\x5fdenied'` on ClickHouse POST / and on
    //    `/api/v1/query` with `x-trajectdb-sql-dialect: clickhouse`, PLUS chained merges
    //    (`chain_a -> chain_b; chain_b -> main`) via `migrations/record` (`statements` and `sql`)
    //    and `migrations/rollback` (`inverse_sqls`) MUST all be refused BEFORE the Raft log!
    let mut ch_headers = BTreeMap::new();
    ch_headers.insert("x-trajectdb-sql-dialect".into(), "clickhouse".into());

    let log_len_before = group.status().unwrap().log_len;
    for (label, cmd) in [
        (
            "ClickHouse POST / escaped branch 'exp\\x5fdenied'",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "query=MERGE%20BRANCH%20'exp%5Cx5fdenied'%20INTO%20main%20TENANT%20'eu-corp'"
                    .into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "POST /api/v1/query with ClickHouse dialect header escaped branch 'exp\\x5fdenied'",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"query":"MERGE BRANCH 'exp\\x5fdenied' INTO main TENANT 'eu-corp'"}"#,
                ),
                headers: ch_headers.clone(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "migrations/record chained MERGE BRANCH chain_a -> chain_b -> main (statements)",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"version":"v_chain_stmt","statements":["MERGE BRANCH chain_a INTO chain_b TENANT 'eu-corp'","MERGE BRANCH chain_b INTO main TENANT 'eu-corp'"]}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "migrations/record chained MERGE BRANCH chain_a -> chain_b -> main (sql)",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"version":"v_chain_sql","sql":"MERGE BRANCH chain_a INTO chain_b TENANT 'eu-corp'; MERGE BRANCH chain_b INTO main TENANT 'eu-corp'"}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "migrations/rollback chained inverse_sqls chain_a -> chain_b -> main",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/rollback".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"version":"v_already_applied","inverse_sqls":["MERGE BRANCH chain_a INTO chain_b TENANT 'eu-corp'","MERGE BRANCH chain_b INTO main TENANT 'eu-corp'"]}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
    ] {
        let res = group.propose_cmd_local(cmd, None);
        assert!(
            matches!(res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "{label} must be refused before Raft log with geo_residency_violation: {res:?}"
        );
    }
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before,
        "denied ClickHouse-escaped and chained branch merges must not append to the Raft log"
    );

    // 3. Allowed ClickHouse POST / with escaped branch `'exp\x5fok'` MUST stamp its eval trace
    //    tenant and succeed with HTTP 200!
    let ch_ok = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/".into(),
        query: "query=MERGE%20BRANCH%20'exp%5Cx5fok'%20INTO%20main%20TENANT%20'eu-corp'".into(),
        body_b64: String::new(),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: None,
    };
    let (idx, term, spans) = group
        .propose_cmd_local(ch_ok, None)
        .expect("propose escaped ClickHouse exp_ok merge")
        .expect("leader accepted");
    let ok_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("commit escaped exp_ok merge");
    assert_eq!(ok_rec.http_status, Some(200), "{ok_rec:?}");

    // 4. Re-sending already-applied migration `v_already_applied` (even if body lists a denied
    //    merge) skips precheck and returns HTTP 200 idempotently, matching handle_admin_record_migration.
    let reapplied_body = r#"{"version":"v_already_applied","checksum":"aabbccdd","statements":["MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'"]}"#;
    let (idx, term, spans) = group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(reapplied_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
            None,
        )
        .expect("already-applied migration must not be precheck-refused")
        .expect("leader accepted");
    let reap_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("commit already-applied migration");
    assert_eq!(reap_rec.http_status, Some(200), "{reap_rec:?}");

    // 5. Wrong JSON type (`inverse_sqls` as string instead of array) is treated as absent by the
    //    handler and must NOT be falsely precheck-refused with 403!
    let noop_rb_body = r#"{"version":"v_already_applied","inverse_sqls":"MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'"}"#;
    let (idx, term, spans) = group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/rollback".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(noop_rb_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
            None,
        )
        .expect("string inverse_sqls must not be falsely precheck-refused")
        .expect("leader accepted");
    let noop_rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("commit string inverse_sqls rollback");
    assert_eq!(noop_rec.http_status, Some(200), "{noop_rec:?}");

    assert!(group.status().unwrap().last_apply_error.is_none());
    let scores = db.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
    let score_ids: Vec<String> = scores
        .rows
        .iter()
        .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
        .collect();
    assert_eq!(
        score_ids,
        vec!["sc_esc_ok".to_string()],
        "only sc_esc_ok from escaped ClickHouse exp_ok merge should be stored: {score_ids:?}"
    );
}

// ============================================================================
// Test 18: Level-2 MCP Standard dialect parity, `database()` rewrite on
//          `/api/v1/query` & ClickHouse `POST /`, and `PREPARE`/`EXECUTE`
// ============================================================================

#[test]
fn multiraft_level2_mcp_standard_dialect_database_rewrite_and_prepared_execute_branch_merge() {
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::storage::branching::{BranchCatalog, MAIN_BRANCH};

    let dir = TempDir::new("multiraft_l2_mcp_db_rewrite_prepared_merge");
    let db_dir = dir.0.join("db");
    let eu = RegionId::new("eu-west-1").unwrap();

    let open_db = |path: &std::path::Path| {
        let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
        cfg.region_id = Some("eu-west-1".into());
        TrajectDb::open(cfg).expect("open geo db")
    };

    let db_ok_tid = TraceId::new_random();
    let prep_ok_tid = TraceId::new_random();
    let denied_tid = TraceId::new_random();

    let mk_eu_span = |tid: TraceId, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String("eu-corp".into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000,
            attributes: attrs,
            ..Span::default()
        }
    };
    let mk_unscoped_eval = |score_id: &str, tid: TraceId| EvalScore {
        score_id: score_id.into(),
        trace_id: tid,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.93),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };

    {
        let db = open_db(&db_dir);
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
        )
        .unwrap();
        // Create databases named after branches so `?database=exp_denied` and `?database=exp_db_ok`
        // pass the handler's database-existence check and trigger `replace_current_database_calls`.
        db.query("CREATE DATABASE exp_denied").unwrap();
        db.query("CREATE DATABASE exp_db_ok").unwrap();
        for name in ["exp_denied", "exp_db_ok", "exp_prep_ok"] {
            db.create_branch(name, Some(MAIN_BRANCH), "eu-corp", name)
                .unwrap();
        }
        db.flush().unwrap();
    }
    {
        let cat = BranchCatalog::open(&db_dir, None).expect("open branch catalog");
        cat.write_eval_to_branch(
            "exp_denied",
            "eu-corp",
            mk_unscoped_eval("sc_denied_r7", denied_tid),
        )
        .unwrap();
        cat.write_span_to_branch("exp_db_ok", "eu-corp", mk_eu_span(db_ok_tid, "sp_db_ok"))
            .unwrap();
        cat.write_eval_to_branch(
            "exp_db_ok",
            "eu-corp",
            mk_unscoped_eval("sc_db_ok", db_ok_tid),
        )
        .unwrap();
        cat.write_span_to_branch(
            "exp_prep_ok",
            "eu-corp",
            mk_eu_span(prep_ok_tid, "sp_prep_ok"),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "exp_prep_ok",
            "eu-corp",
            mk_unscoped_eval("sc_prep_ok", prep_ok_tid),
        )
        .unwrap();
    }

    let db = Arc::new(open_db(&db_dir));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.0.join("raft"),
        Arc::clone(&db),
    ))
    .expect("open ShardRaftGroup");
    group.trigger_election().expect("elect leader");
    group.apply_committed().expect("apply election noop");
    assert!(group.maybe_propose_apply_level_adoption().expect("adopt l2"));
    group.apply_committed().expect("apply adopt l2");
    assert_eq!(group.status().unwrap().apply_level, APPLY_LEVEL_MAX);

    // Prepare persistent statements `pm_denied` and parameterized `pm_param` on the shard.
    for prep_sql in [
        "PREPARE pm_denied AS MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'",
        "PREPARE pm_param AS MERGE BRANCH $1 INTO main TENANT $2",
    ] {
        let (idx, term, spans) = group
            .propose_cmd_local(
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        format!(r#"{{"query":"{prep_sql}"}}"#).as_bytes(),
                    ),
                    headers: BTreeMap::new(),
                    auth_token: None,
                    principal: None,
                },
                None,
            )
            .expect("propose PREPARE")
            .expect("leader accepted");
        let rec = group
            .wait_for_commit(idx, term, spans, Duration::from_secs(5))
            .expect("commit PREPARE");
        assert_eq!(rec.http_status, Some(200), "{rec:?}");
    }

    let mut ch_headers = BTreeMap::new();
    ch_headers.insert("x-trajectdb-sql-dialect".into(), "clickhouse".into());
    let mut x_ch_db_headers = BTreeMap::new();
    x_ch_db_headers.insert("x-clickhouse-database".into(), "exp_denied".into());

    let log_len_before = group.status().unwrap().log_len;
    for (label, cmd) in [
        (
            "MCP trajectdb_query_sql Standard SQL with clickhouse header and trailing backslash literal",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"MERGE BRANCH exp_denied INTO main TENANT 'x\\' TENANT 'eu-corp'"}}}"#,
                ),
                headers: ch_headers,
                auth_token: None,
                principal: None,
            },
        ),
        (
            "POST /api/v1/query?database=exp_denied MERGE BRANCH database() INTO main",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: "database=exp_denied".into(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"query":"MERGE BRANCH database() INTO main TENANT 'eu-corp'"}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ClickHouse POST /?database=exp_denied MERGE BRANCH database() INTO main",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "database=exp_denied&query=MERGE%20BRANCH%20database()%20INTO%20main%20TENANT%20'eu-corp'"
                    .into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ClickHouse POST / X-ClickHouse-Database header MERGE BRANCH database() INTO main",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "query=MERGE%20BRANCH%20database()%20INTO%20main%20TENANT%20'eu-corp'".into(),
                body_b64: String::new(),
                headers: x_ch_db_headers,
                auth_token: None,
                principal: None,
            },
        ),
        (
            "POST /api/v1/query EXECUTE pm_denied",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"query":"EXECUTE pm_denied"}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ClickHouse POST / EXECUTE pm_param('exp_denied', 'eu-corp')",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "query=EXECUTE%20pm_param('exp_denied',%20'eu-corp')".into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "MCP trajectdb_query_sql EXECUTE pm_denied",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"EXECUTE pm_denied"}}}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ExecuteDdl EXECUTE pm_denied",
            MultiRaftCmd::execute_ddl(0, "EXECUTE pm_denied".into(), None),
        ),
        (
            "migrations/record inline PREPARE + EXECUTE MERGE BRANCH",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"version":"v_inline_prep","statements":["PREPARE pm_inline AS MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'","EXECUTE pm_inline"]}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
    ] {
        let res = group.propose_cmd_local(cmd, None);
        assert!(
            matches!(res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
            "{label} must be refused before Raft log with geo_residency_violation: {res:?}"
        );
    }
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before,
        "none of the denied MCP / database() / EXECUTE branch merges may append to the Raft log"
    );

    // Allowed `database()` rewrite on ClickHouse POST / and allowed `EXECUTE pm_param(...)` MUST
    // stamp eval trace tenants and succeed HTTP 200!
    for (label, cmd) in [
        (
            "ClickHouse POST /?database=exp_db_ok MERGE BRANCH database() INTO main",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "database=exp_db_ok&query=MERGE%20BRANCH%20database()%20INTO%20main%20TENANT%20'eu-corp'"
                    .into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "POST /api/v1/query EXECUTE pm_param('exp_prep_ok', 'eu-corp')",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"query":"EXECUTE pm_param('exp_prep_ok', 'eu-corp')"}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
    ] {
        let (idx, term, spans) = group
            .propose_cmd_local(cmd, None)
            .unwrap_or_else(|e| panic!("{label} propose failed: {e}"))
            .expect("leader accepted");
        let rec = group
            .wait_for_commit(idx, term, spans, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{label} commit failed: {e}"));
        assert_eq!(rec.http_status, Some(200), "{label} failed: {rec:?}");
    }

    assert!(group.status().unwrap().last_apply_error.is_none());
    let scores = db.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
    let score_ids: Vec<String> = scores
        .rows
        .iter()
        .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
        .collect();
    assert_eq!(
        score_ids,
        vec!["sc_db_ok".to_string(), "sc_prep_ok".to_string()],
        "allowed database() and EXECUTE branch merges must store stamped evals: {score_ids:?}"
    );

    // 9-deep nested `PREPARE`/`EXECUTE` chain (`d8 -> d7 -> ... -> d0 -> MERGE BRANCH exp_denied`)
    // MUST fail closed BEFORE entering the Raft log across every SQL carrier!
    let mut depth_prepares = vec![
        "PREPARE d0 AS MERGE BRANCH exp_denied INTO main TENANT 'eu-corp'".to_string(),
    ];
    for hop in 1..=8 {
        depth_prepares.push(format!("PREPARE d{hop} AS EXECUTE d{}", hop - 1));
    }
    for prep_sql in &depth_prepares {
        let (idx, term, spans) = group
            .propose_cmd_local(
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        format!(r#"{{"query":"{prep_sql}"}}"#).as_bytes(),
                    ),
                    headers: BTreeMap::new(),
                    auth_token: None,
                    principal: None,
                },
                None,
            )
            .expect("propose depth PREPARE")
            .expect("leader accepted");
        let rec = group
            .wait_for_commit(idx, term, spans, Duration::from_secs(5))
            .expect("commit depth PREPARE");
        assert_eq!(rec.http_status, Some(200), "{rec:?}");
    }
    let log_len_before_depth = group.status().unwrap().log_len;
    for (label, cmd) in [
        (
            "POST /api/v1/query 9-deep EXECUTE d8",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(br#"{"query":"EXECUTE d8"}"#),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ClickHouse POST / 9-deep EXECUTE d8",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/".into(),
                query: "query=EXECUTE%20d8".into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "MCP trajectdb_query_sql 9-deep EXECUTE d8",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"EXECUTE d8"}}}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "migrations/record 9-deep EXECUTE d8",
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/admin/migrations/record".into(),
                query: String::new(),
                body_b64: trajectdb::codec::base64::base64_encode(
                    br#"{"version":"v_depth9","statements":["EXECUTE d8"]}"#,
                ),
                headers: BTreeMap::new(),
                auth_token: None,
                principal: None,
            },
        ),
        (
            "ExecuteDdl 9-deep EXECUTE d8",
            MultiRaftCmd::execute_ddl(0, "EXECUTE d8".into(), None),
        ),
    ] {
        let res = group.propose_cmd_local(cmd, None);
        assert!(
            matches!(res, Err(trajectdb::DbError::InvalidArgument(ref m)) if m.contains("nesting depth limit")),
            "{label} must fail closed before Raft log on EXECUTE depth limit: {res:?}"
        );
    }
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before_depth,
        "9-deep EXECUTE chains must not append to the Raft log"
    );

    // Superuser-role (`is_superuser: true`, `resolved_role: Some("super_ops")`) `PREPARE` +
    // `EXECUTE` via MCP `trajectdb_query_sql` and `/api/v1/admin/migrations/record` uses
    // `prepared_stmt_key(Some("super_ops"), ...)` (NOT `None`!). Verify pre-log refusal for
    // denied merge and stamped HTTP 200 success for allowed merges under `super_ops`.
    {
        use std::collections::HashSet;
        use trajectdb::security::RoleDef;

        let su_dir = TempDir::new("multiraft_l2_superuser_role_mcp_mig_execute");
        let su_db_dir = su_dir.0.join("db");
        let open_su_db = |path: &std::path::Path| {
            let mut cfg = DbConfig::new(path).with_geo_default_deny_unregistered(true);
            cfg.region_id = Some("eu-west-1".into());
            cfg.api_keys = vec!["admin-secret-key".into()];
            TrajectDb::open(cfg).expect("open superuser-role geo db")
        };
        let su_mcp_tid = TraceId::new_random();
        let su_mig_tid = TraceId::new_random();
        let su_q_tid = TraceId::new_random();
        let su_qdb_tid = TraceId::new_random();
        let su_denied_tid = TraceId::new_random();
        {
            let sdb = open_su_db(&su_db_dir);
            let eu_reg = RegionId::new("eu-west-1").unwrap();
            sdb.set_geo_residency_policy(
                GeoResidencyPolicy::strict_pinned("eu-corp", eu_reg.clone(), vec![eu_reg]).unwrap(),
            )
            .unwrap();
            sdb.query("CREATE DATABASE su_db").unwrap();
            sdb.create_role(RoleDef {
                role_name: "super_ops".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some("key-super-ops".into()),
                created_ns: now_unix_nanos(),
            })
            .unwrap();
            for name in [
                "exp_su_denied",
                "exp_su_mcp_ok",
                "exp_su_mig_ok",
                "exp_su_q_ok",
                "exp_su_qdb_ok",
            ] {
                sdb.create_branch(name, Some(MAIN_BRANCH), "eu-corp", name)
                    .unwrap();
            }
            sdb.flush().unwrap();
        }
        {
            let cat = BranchCatalog::open(&su_db_dir, None).expect("open su branch catalog");
            cat.write_eval_to_branch(
                "exp_su_denied",
                "eu-corp",
                mk_unscoped_eval("sc_su_denied", su_denied_tid),
            )
            .unwrap();
            for (br, tid, sp_name, sc_id) in [
                ("exp_su_mcp_ok", su_mcp_tid, "sp_su_mcp_ok", "sc_su_mcp_ok"),
                ("exp_su_mig_ok", su_mig_tid, "sp_su_mig_ok", "sc_su_mig_ok"),
                ("exp_su_q_ok", su_q_tid, "sp_su_q_ok", "sc_su_q_ok"),
                ("exp_su_qdb_ok", su_qdb_tid, "sp_su_qdb_ok", "sc_su_qdb_ok"),
            ] {
                cat.write_span_to_branch(br, "eu-corp", mk_eu_span(tid, sp_name))
                    .unwrap();
                cat.write_eval_to_branch(br, "eu-corp", mk_unscoped_eval(sc_id, tid))
                    .unwrap();
            }
        }

        let sdb = Arc::new(open_su_db(&su_db_dir));
        let sgroup = ShardRaftGroup::open(ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            su_dir.0.join("raft"),
            Arc::clone(&sdb),
        ))
        .expect("open superuser ShardRaftGroup");
        sgroup.trigger_election().expect("elect leader");
        sgroup.apply_committed().expect("apply election noop");
        assert!(sgroup.maybe_propose_apply_level_adoption().expect("adopt l2"));
        sgroup.apply_committed().expect("apply adopt l2");
        assert_eq!(sgroup.status().unwrap().apply_level, APPLY_LEVEL_MAX);

        // Prepare `su_denied` and `su_ok` under superuser role `super_ops` via MCP!
        for prep_sql in [
            "PREPARE su_denied AS MERGE BRANCH exp_su_denied INTO main TENANT 'eu-corp'",
            "PREPARE su_ok AS MERGE BRANCH $1 INTO main TENANT $2",
        ] {
            let (idx, term, spans) = sgroup
                .propose_cmd_local(
                    MultiRaftCmd::ApplyLocalHttpWrite {
                        fencing_term: 0,
                        method: "POST".into(),
                        path: "/mcp".into(),
                        query: String::new(),
                        body_b64: trajectdb::codec::base64::base64_encode(
                            format!(
                                r#"{{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":"{prep_sql}"}}}}}}"#
                            )
                            .as_bytes(),
                        ),
                        headers: BTreeMap::new(),
                        auth_token: Some("key-super-ops".into()),
                        principal: None,
                    },
                    None,
                )
                .expect("propose super_ops PREPARE via MCP")
                .expect("leader accepted");
            let rec = sgroup
                .wait_for_commit(idx, term, spans, Duration::from_secs(5))
                .expect("commit super_ops PREPARE");
            assert_eq!(rec.http_status, Some(200), "{rec:?}");
        }

        // Also prepare `su_db_denied` and `su_db_ok` via explicit-database `POST /api/v1/query?database=su_db`
        // under `super_ops` — that path maps superuser to `None` (`__admin__` namespace)!
        for prep_sql in [
            "PREPARE su_db_denied AS MERGE BRANCH exp_su_denied INTO main TENANT 'eu-corp'",
            "PREPARE su_db_ok AS MERGE BRANCH $1 INTO main TENANT $2",
        ] {
            let (idx, term, spans) = sgroup
                .propose_cmd_local(
                    MultiRaftCmd::ApplyLocalHttpWrite {
                        fencing_term: 0,
                        method: "POST".into(),
                        path: "/api/v1/query".into(),
                        query: "database=su_db".into(),
                        body_b64: trajectdb::codec::base64::base64_encode(
                            format!(r#"{{"query":"{prep_sql}"}}"#).as_bytes(),
                        ),
                        headers: BTreeMap::new(),
                        auth_token: Some("key-super-ops".into()),
                        principal: None,
                    },
                    None,
                )
                .expect("propose super_ops PREPARE via /api/v1/query?database=su_db")
                .expect("leader accepted");
            let rec = sgroup
                .wait_for_commit(idx, term, spans, Duration::from_secs(5))
                .expect("commit super_ops explicit-db PREPARE");
            assert_eq!(rec.http_status, Some(200), "{rec:?}");
        }

        // Denied `EXECUTE` under `super_ops` MUST be refused before Raft log on MCP,
        // `/api/v1/admin/migrations/record`, plain `POST /api/v1/query` (`raw_role`), AND
        // explicit-db `POST /api/v1/query?database=su_db` (`query_role`)!
        let su_log_before = sgroup.status().unwrap().log_len;
        for (label, cmd) in [
            (
                "MCP superuser-role EXECUTE su_denied",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"EXECUTE su_denied"}}}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
            (
                "migrations/record superuser-role EXECUTE su_denied",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/admin/migrations/record".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"version":"v_su_denied","statements":["EXECUTE su_denied"]}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
            (
                "plain POST /api/v1/query superuser-role EXECUTE su_denied (raw_role)",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"query":"EXECUTE su_denied"}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
            (
                "explicit-db POST /api/v1/query?database=su_db superuser-role EXECUTE su_db_denied (query_role)",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: "database=su_db".into(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"query":"EXECUTE su_db_denied"}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
        ] {
            let res = sgroup.propose_cmd_local(cmd, None);
            assert!(
                matches!(res, Err(trajectdb::DbError::PermissionDenied(ref m)) if m.contains("geo_residency_violation")),
                "{label} must be refused before Raft log: {res:?}"
            );
        }
        assert_eq!(
            sgroup.status().unwrap().log_len,
            su_log_before,
            "denied superuser-role EXECUTEs must not append to Raft log"
        );

        // Allowed superuser-role MCP, migration, plain `/api/v1/query`, and explicit-db
        // `/api/v1/query?database=su_db` EXECUTEs MUST stamp and store their evals!
        for (label, cmd) in [
            (
                "MCP superuser-role EXECUTE su_ok('exp_su_mcp_ok', 'eu-corp')",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/mcp".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"EXECUTE su_ok('exp_su_mcp_ok', 'eu-corp')"}}}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
            (
                "migrations/record superuser-role EXECUTE su_ok('exp_su_mig_ok', 'eu-corp')",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/admin/migrations/record".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"version":"v_su_ok","statements":["EXECUTE su_ok('exp_su_mig_ok', 'eu-corp')"]}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
            (
                "plain POST /api/v1/query superuser-role EXECUTE su_ok('exp_su_q_ok', 'eu-corp')",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"query":"EXECUTE su_ok('exp_su_q_ok', 'eu-corp')"}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
            (
                "explicit-db POST /api/v1/query?database=su_db superuser-role EXECUTE su_db_ok('exp_su_qdb_ok', 'eu-corp')",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: 0,
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: "database=su_db".into(),
                    body_b64: trajectdb::codec::base64::base64_encode(
                        br#"{"query":"EXECUTE su_db_ok('exp_su_qdb_ok', 'eu-corp')"}"#,
                    ),
                    headers: BTreeMap::new(),
                    auth_token: Some("key-super-ops".into()),
                    principal: None,
                },
            ),
        ] {
            let (idx, term, spans) = sgroup
                .propose_cmd_local(cmd, None)
                .unwrap_or_else(|e| panic!("{label} propose failed: {e}"))
                .expect("leader accepted");
            let rec = sgroup
                .wait_for_commit(idx, term, spans, Duration::from_secs(5))
                .unwrap_or_else(|e| panic!("{label} commit failed: {e}"));
            assert_eq!(rec.http_status, Some(200), "{label} failed: {rec:?}");
        }
        assert!(sgroup.status().unwrap().last_apply_error.is_none());
        let su_scores = sdb.query("SELECT score_id FROM scores ORDER BY score_id").unwrap();
        let su_ids: Vec<String> = su_scores
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            su_ids,
            vec![
                "sc_su_mcp_ok".to_string(),
                "sc_su_mig_ok".to_string(),
                "sc_su_q_ok".to_string(),
                "sc_su_qdb_ok".to_string(),
            ],
            "superuser-role MCP, migration, and /api/v1/query EXECUTEs must stamp and store evals: {su_ids:?}"
        );
    }
}

// ============================================================================
// Test 19: Level-2 /api/v1/edge/sync manifest mode ignores unused `memories`
//          while push mode still refuses unregistered memories pre-log
// ============================================================================

#[test]
fn multiraft_level2_edge_sync_manifest_with_memories_is_accepted_while_push_enforces_geo() {
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};

    let dir = TempDir::new("mr_l2_edge_sync_manifest_geo");
    let mut cfg = DbConfig::new(dir.0.join("db")).with_geo_default_deny_unregistered(true);
    cfg.region_id = Some("eu-west-1".into());
    cfg.api_keys = vec!["admin-edge-manifest-key".into()];
    let db = Arc::new(TrajectDb::open(cfg).expect("open geo db"));
    let eu = RegionId::new("eu-west-1").unwrap();
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("eu-corp", eu.clone(), vec![eu]).unwrap(),
    )
    .unwrap();

    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.0.join("raft"),
        Arc::clone(&db),
    ))
    .expect("open ShardRaftGroup");
    group.trigger_election().expect("elect leader");
    group.apply_committed().expect("apply election noop");
    assert!(group.maybe_propose_apply_level_adoption().expect("adopt l2"));
    group.apply_committed().expect("apply adopt l2");
    assert_eq!(group.status().unwrap().apply_level, APPLY_LEVEL_MAX);

    let mk_edge_cmd = |body: &[u8]| MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/edge/sync".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(body),
        headers: BTreeMap::new(),
        auth_token: Some("admin-edge-manifest-key".into()),
        principal: None,
    };

    // 1. Manifest mode with an unused `memories` array must NOT be rejected by the push-only
    //    memory geo pre-check and must return HTTP 200 cleanly.
    let manifest_body =
        br#"{"mode":"manifest","chunk_hashes":[],"memories":[{"memory_id":"m","content":"x"}]}"#;
    let (idx, term, spans) = group
        .propose_cmd_local(mk_edge_cmd(manifest_body), None)
        .expect("manifest mode with unused memories must not be refused pre-log")
        .expect("leader accepted");
    let rec = group
        .wait_for_commit(idx, term, spans, Duration::from_secs(5))
        .expect("commit manifest mode");
    assert_eq!(
        rec.http_status,
        Some(200),
        "manifest mode edge/sync must return 200: {rec:?}"
    );
    assert!(group.status().unwrap().last_apply_error.is_none());
    assert_eq!(
        db.query("SELECT memory_id FROM memories").unwrap().rows.len(),
        0,
        "manifest mode must not persist ignored memories"
    );

    // 2. Push mode with the same untagged memory MUST still be refused BEFORE entering the Raft
    //    log with `geo_residency_violation`.
    let log_len_before = group.status().unwrap().log_len;
    let push_body = br#"{"mode":"push","memories":[{"memory_id":"m","content":"x"}]}"#;
    let push_res = group.propose_cmd_local(mk_edge_cmd(push_body), None);
    assert!(
        matches!(
            push_res,
            Err(trajectdb::DbError::PermissionDenied(ref msg))
                if msg.contains("geo_residency_violation")
        ),
        "push mode with unregistered memory must be refused pre-log with geo_residency_violation: {push_res:?}"
    );
    assert_eq!(
        group.status().unwrap().log_len,
        log_len_before,
        "refused push mode edge/sync must not append to Raft log"
    );
}
