//! Integration tests for deterministic partial span merges across WAL replication,
//! compaction, flush timing, and stateless reads, plus deterministic leader-evaluated
//! Multi-Raft SQL `INSERT INTO spans/scores` and atomic multi-row score inserts.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId, ATTR_PARTIAL_MASK};
use trajectdb::model::span::{Span, SpanLwwMerger, SpanStatus};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_partial_merge_raft_insert_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_db_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn parse_span(raw: &str) -> Span {
    let val = json::parse(raw).expect("valid span json");
    Span::from_json(&val).expect("Span::from_json")
}

#[test]
fn partial_span_merge_explicit_clears_roundtrip_and_associativity() {
    let tid = "11111111111111111111111111111111";
    let sid = "2222222222222222";

    // Plain non-LWW JSON span must NOT turn on LWW mode or expose internal mask in public JSON.
    let plain = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"plain_call","start_ns":1000000}}"#
    ));
    assert!(
        !plain.has_lww_attrs(),
        "partial mask must not activate LWW mode on non-LWW spans"
    );
    let pub_json = plain.to_json();
    assert!(
        pub_json
            .get("attributes")
            .and_then(|a| a.get(ATTR_PARTIAL_MASK))
            .is_none(),
        "public to_json() must hide internal partial mask"
    );

    // Build v1 (full), v2 (explicit numeric/string/attribute clears including comma-containing key),
    // and v3 (partial status/output update).
    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm_call","model":"gpt-5","session_id":"sess-42","start_ns":1000000,"input_tokens":120,"cost_usd":0.42,"step_index":3,"output_text":"draft","attributes":{{"tier":"gold","keep":"yes","note,attributes":"comma_val"}},"_version":1}}"#
    ));
    let mut v2_val = json::parse(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"","input_tokens":0,"cost_usd":0.0,"step_index":0,"output":"","attributes":{{"tier":null,"note,attributes":null}},"_version":2}}"#
    ))
    .unwrap();
    // Exercise fast owned JSON path to ensure `"output": ""` clear is preserved before take_first_non_null.
    let v2 = Span::from_json_owned_fast(&mut v2_val, false).expect("from_json_owned_fast");
    let v3 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","end_ns":5000000,"status":"OK","_version":3}}"#
    ));

    // Internal JSON round-trip (Multi-Raft / WAL shipping / rebalance) must preserve masks losslessly.
    let v1_rt = Span::from_internal_json(&v1.to_internal_json()).unwrap();
    let v2_rt = Span::from_internal_json(&v2.to_internal_json()).unwrap();
    let v3_rt = Span::from_internal_json(&v3.to_internal_json()).unwrap();
    assert_eq!(v1.partial_mask(), v1_rt.partial_mask());
    assert_eq!(v2.partial_mask(), v2_rt.partial_mask());
    assert_eq!(v3.partial_mask(), v3_rt.partial_mask());

    // Wholesale legacy span (no partial mask) stays mask-free across to_internal_json -> from_internal_json.
    let wholesale = Span {
        trace_id: TraceId::parse_flexible(tid).unwrap(),
        span_id: SpanId::parse_flexible(sid).unwrap(),
        name: "wholesale".into(),
        start_ns: 2_000_000,
        end_ns: 3_000_000,
        ..Span::default()
    };
    let wholesale_rt = Span::from_internal_json(&wholesale.to_internal_json()).unwrap();
    assert!(wholesale_rt.partial_mask().is_none());

    // Associativity check: (v3 ⊕ v2) ⊕ v1 == v3 ⊕ (v2 ⊕ v1).
    let mut left = v3_rt.clone();
    left.merge_partial_from(&v2_rt);
    left.merge_partial_from(&v1_rt);

    let mut v21 = v2_rt.clone();
    v21.merge_partial_from(&v1_rt);
    let mut right = v3_rt.clone();
    right.merge_partial_from(&v21);

    assert_eq!(left.name, "");
    assert_eq!(left.model, "gpt-5");
    assert_eq!(left.session_id, "sess-42");
    assert_eq!(left.start_ns, 1_000_000);
    assert_eq!(left.end_ns, 5_000_000);
    assert_eq!(left.status, SpanStatus::Ok);
    assert_eq!(left.input_tokens, 0, "explicit numeric clear 0 must survive");
    assert_eq!(left.cost_usd, 0.0, "explicit float clear 0.0 must survive");
    assert_eq!(left.step_index, 0, "explicit step_index clear 0 must survive");
    assert_eq!(left.output_text, "", "fast-path empty output clear must survive");
    assert_eq!(
        left.attributes.get("keep").and_then(|v| v.as_str()),
        Some("yes"),
        "comma in cleared attr key must not clear unrelated attributes"
    );
    assert!(!left.attributes.contains_key("tier"));
    assert!(!left.attributes.contains_key("note,attributes"));

    assert_eq!(left.name, right.name);
    assert_eq!(left.model, right.model);
    assert_eq!(left.start_ns, right.start_ns);
    assert_eq!(left.end_ns, right.end_ns);
    assert_eq!(left.input_tokens, right.input_tokens);
    assert_eq!(left.cost_usd, right.cost_usd);
    assert_eq!(left.output_text, right.output_text);
    assert_eq!(left.attributes, right.attributes);

    // Permutation invariance across all 6 scan orders via SpanLwwMerger.
    let items = [(1u64, &v1_rt), (2u64, &v2_rt), (3u64, &v3_rt)];
    let perms = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for p in perms {
        let mut m = SpanLwwMerger::new(items[p[0]].0, false, 1, items[p[0]].1.clone());
        m.push(items[p[1]].0, false, 2, items[p[1]].1.clone());
        m.push(items[p[2]].0, false, 3, items[p[2]].1.clone());
        let (ver, del, _, sp) = m.finalize();
        assert_eq!(ver, 3);
        assert!(!del);
        assert_eq!(sp.name, left.name);
        assert_eq!(sp.model, left.model);
        assert_eq!(sp.start_ns, left.start_ns);
        assert_eq!(sp.end_ns, left.end_ns);
        assert_eq!(sp.input_tokens, 0);
        assert_eq!(sp.output_text, "");
        assert_eq!(sp.attributes, left.attributes);
    }
}

#[test]
fn partial_span_merge_converges_across_wal_follower_compaction_repack_and_stateless_s3() {
    let tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sid = "bbbbbbbbbbbbbbbb";

    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm_call","model":"gpt-5","session_id":"sess-9","start_ns":1700000001000000000,"input_tokens":150,"cost_usd":0.25,"attributes":{{"project_id":"tenant_a","tier":"gold"}},"_version":1}}"#
    ));
    let v2 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","input_tokens":0,"cost_usd":0.0,"end_ns":1700000005000000000,"output_text":"done","attributes":{{"project_id":"tenant_a","tier":null}},"_version":2}}"#
    ));
    let v3 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","attributes":{{"project_id":"tenant_a"}},"_version":3}}"#
    ));
    let other_tenant = parse_span(
        r#"{"trace_id":"cccccccccccccccccccccccccccccccc","span_id":"dddddddddddddddd","name":"other","start_ns":1700000002000000000,"attributes":{"project_id":"tenant_b"}}"#,
    );

    // 1. Leader writes v1, v2, v3 across separate mixed-tenant segments, flushes, runs tenant-repack
    //    compaction, and restarts from disk.
    let leader_dir = TempDirGuard::new("leader");
    let follower_dir = TempDirGuard::new("follower");
    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        leader.ingest_spans(vec![v1.clone(), other_tenant.clone()]).unwrap();
        leader.flush().unwrap();
        leader.ingest_spans(vec![v2.clone()]).unwrap();
        leader.flush().unwrap();
        leader.ingest_spans(vec![v3.clone()]).unwrap();
        leader.flush().unwrap();

        // Replicate all WAL entries to async WAL-shipping follower.
        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        follower.flush().unwrap();

        // Trigger mixed-tenant compaction on leader.
        let _ = leader.compact_tenant_partitioned(10_000);

        let query = format!(
            "SELECT name, model, session_id, start_ns, end_ns, input_tokens, cost_usd, status, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        );
        let l_res = leader.query(&query).unwrap();
        let f_res = follower.query(&query).unwrap();
        assert_eq!(l_res.rows.len(), 1);
        assert_eq!(f_res.rows.len(), 1);
        assert_eq!(l_res.rows, f_res.rows, "leader and WAL follower must agree");

        let row = &l_res.rows[0];
        assert_eq!(row[0].as_str(), Some("llm_call"));
        assert_eq!(row[1].as_str(), Some("gpt-5"));
        assert_eq!(row[2].as_str(), Some("sess-9"));
        assert_eq!(row[3].as_i64(), Some(1_700_000_001_000_000_000));
        assert_eq!(row[4].as_i64(), Some(1_700_000_005_000_000_000));
        assert_eq!(row[5].as_i64(), Some(0), "numeric clear input_tokens=0 must survive compaction");
        assert_eq!(row[6].as_f64(), Some(0.0), "numeric clear cost_usd=0.0 must survive compaction");
        assert_eq!(row[7].as_str(), Some("OK"));
        assert_eq!(row[8].as_str(), Some("done"));
    }

    // Reopen leader from disk and verify numeric clears + merged fields survive restart.
    {
        let reopened = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let res = reopened
            .query(&format!(
                "SELECT name, model, input_tokens, cost_usd, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some("llm_call"));
        assert_eq!(res.rows[0][1].as_str(), Some("gpt-5"));
        assert_eq!(res.rows[0][2].as_i64(), Some(0));
        assert_eq!(res.rows[0][3].as_f64(), Some(0.0));
        assert_eq!(res.rows[0][4].as_str(), Some("done"));
        assert_eq!(res.rows[0][5].as_str(), Some("OK"));
    }

    // 2. Flush-timing invariance: two nodes apply unversioned R1, R2 then versioned V;
    //    node A flushes between R1 and R2 while node B keeps both in memtable.
    let node_a_dir = TempDirGuard::new("flush_a");
    let node_b_dir = TempDirGuard::new("flush_b");
    let r1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"step","output_tokens":10,"end_ns":1700000010000000000}}"#
    ));
    let r2 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output_tokens":50,"end_ns":1700000020000000000}}"#
    ));
    let v_up = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":1}}"#
    ));
    let db_a = TrajectDb::open(test_db_cfg(node_a_dir.path())).unwrap();
    let db_b = TrajectDb::open(test_db_cfg(node_b_dir.path())).unwrap();

    db_a.ingest_spans(vec![r1.clone()]).unwrap();
    db_a.flush().unwrap();
    db_a.ingest_spans(vec![r2.clone()]).unwrap();
    db_a.flush().unwrap();
    db_a.ingest_spans_lww(vec![v_up.clone()]).unwrap();

    db_b.ingest_spans(vec![r1, r2]).unwrap();
    db_b.ingest_spans_lww(vec![v_up]).unwrap();

    let qa = db_a
        .query(&format!(
            "SELECT name, output_tokens, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    let qb = db_b
        .query(&format!(
            "SELECT name, output_tokens, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(qa.rows, qb.rows, "merge result must not depend on flush timing");
    assert_eq!(qa.rows[0][0].as_str(), Some("step"));
    assert_eq!(qa.rows[0][1].as_i64(), Some(50));
    assert_eq!(qa.rows[0][2].as_i64(), Some(1_700_000_020_000_000_000));
    assert_eq!(qa.rows[0][3].as_str(), Some("OK"));

    // 3. Stateless S3 unbounded vs LIMIT bounded read parity on partial spans.
    let s3_dir = TempDirGuard::new("s3_partial");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = |node: &str| {
        StatelessS3Config::new("partial-test", s3_dir.path().join(node))
            .with_manifest_poll_ttl_ms(0)
    };
    let s3_writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
    s3_writer.ingest_spans_lww(vec![v1]).unwrap();
    s3_writer.flush().unwrap();
    s3_writer.ingest_spans_lww(vec![v2]).unwrap();
    s3_writer.flush().unwrap();
    s3_writer.ingest_spans_lww(vec![v3]).unwrap();
    s3_writer.flush().unwrap();

    let s3_reader = TrajectDb::open(
        test_db_cfg(&s3_dir.path().join("reader_db"))
            .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
            .with_read_only(true),
    )
    .unwrap();

    let unbounded = s3_reader
        .query("SELECT name, model, input_tokens, output_text, status FROM spans")
        .unwrap();
    let bounded = s3_reader
        .query("SELECT name, model, input_tokens, output_text, status FROM spans LIMIT 10")
        .unwrap();
    assert_eq!(unbounded.rows.len(), 1);
    assert_eq!(
        unbounded.rows, bounded.rows,
        "stateless S3 bounded LIMIT read must return identical merged partial span"
    );
    assert_eq!(bounded.rows[0][0].as_str(), Some("llm_call"));
    assert_eq!(bounded.rows[0][1].as_str(), Some("gpt-5"));
    assert_eq!(bounded.rows[0][2].as_i64(), Some(0));
    assert_eq!(bounded.rows[0][3].as_str(), Some("done"));
    assert_eq!(bounded.rows[0][4].as_str(), Some("OK"));
}

#[test]
fn sql_insert_scores_multi_row_error_is_atomic() {
    let dir = TempDirGuard::new("atomic_scores");
    let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
    let t1 = "11111111111111111111111111111111";
    let t2 = "22222222222222222222222222222222";
    let t3 = "33333333333333333333333333333333";

    // Row 3 has an empty score name -> EvalScore::from_json fails.
    // Rows 1 and 2 MUST NOT be partially persisted!
    let err = db.query(&format!(
        "INSERT INTO scores (trace_id, name, value) VALUES ('{t1}', 'acc_1', 0.9), ('{t2}', 'acc_2', 0.8), ('{t3}', '', 0.5)"
    ));
    assert!(err.is_err(), "invalid row 3 must fail multi-row score insert");

    let count_res = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(
        count_res.rows[0][0].as_i64(),
        Some(0),
        "failed multi-row INSERT INTO scores must leave zero partial rows"
    );

    // Valid multi-row insert succeeds atomically with all rows visible.
    let ok = db
        .query(&format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{t1}', 'acc_1', 0.9), ('{t2}', 'acc_2', 0.8)"
        ))
        .unwrap();
    assert_eq!(ok.rows[0][1].as_i64(), Some(2));
    let count_after = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(count_after.rows[0][0].as_i64(), Some(2));
}

#[test]
fn multiraft_sql_insert_spans_and_scores_determinism_across_three_voters() {
    let base = TempDirGuard::new("multiraft_sql_insert");
    let shard_id = 0u32;

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            base.path().join(format!("node_{node_id}_raft")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaftClusterNode"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let db_dir = base.path().join(format!("node_{}_db", node.node_id()));
        fs::create_dir_all(&db_dir).unwrap();
        let db = Arc::new(TrajectDb::open(test_db_cfg(&db_dir)).unwrap());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != node.node_id())
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(shard_id, peers, Arc::clone(&db), None)
            .expect("attach shard");
        dbs.push(db);
    }

    // Wait for leader election and initial no-op commit across the 3 voters.
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let has_leader = nodes.iter().any(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        if has_leader {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for 3-voter leader");
        thread::sleep(Duration::from_millis(30));
    }

    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id,
            raft_addr: n.addr().to_string(),
            http_addr: n.addr().to_string(),
        })
        .collect();
    let mut shard_map = HashMap::new();
    shard_map.insert(shard_id, endpoints);
    let router = ShardLeaderRouter::with_replicas(shard_map, None, "localhost");

    let tid_explicit = "44444444444444444444444444444444";

    // 1. SQL INSERT INTO spans with omitted span_id + non-literal lower() + volatile now64().
    let body1 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(format!(
            "INSERT INTO spans (trace_id, name, start_ns) VALUES ('{tid_explicit}', lower('LLM_GEN'), toUnixTimestamp64Nano(now64()))"
        )),
    )]))
    .to_canonical_string();
    let r1 = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            body1.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("propose SQL INSERT INTO spans with now64()");
    assert_eq!(r1.http_status, Some(200));

    // 2. SQL INSERT INTO spans with omitted trace_id, omitted span_id, omitted start_ns, and concat().
    let body2 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(
            "INSERT INTO spans (name, model) VALUES (concat('auto_', 'span'), 'gpt-4o')".into(),
        ),
    )]))
    .to_canonical_string();
    let r2 = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            body2.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("propose SQL INSERT INTO spans with random ids");
    assert_eq!(r2.http_status, Some(200));

    // 3. SQL INSERT INTO scores with omitted score_id, omitted created_ns, and volatile rand().
    let body3 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_explicit}', 'acc', rand())"
        )),
    )]))
    .to_canonical_string();
    let r3 = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            body3.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("propose SQL INSERT INTO scores with rand()");
    assert_eq!(r3.http_status, Some(200));

    // 4. Failing multi-row SQL INSERT INTO scores must be rejected atomically before inserting anything.
    let body4 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_explicit}', 'should_not_exist', 0.9), ('{tid_explicit}', '', 0.1)"
        )),
    )]))
    .to_canonical_string();
    let r4 = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/api/v1/query".into(),
        String::new(),
        body4.as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        r4.is_err() || r4.as_ref().is_ok_and(|rc| rc.http_status != Some(200)),
        "invalid multi-row INSERT INTO scores must fail"
    );

    // Wait for all 3 voters to apply through r3.index.
    let target_idx = r3.index;
    let apply_deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let all_caught_up = nodes.iter().all(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.last_applied >= target_idx)
        });
        if all_caught_up {
            break;
        }
        assert!(
            Instant::now() < apply_deadline,
            "timed out waiting for all 3 voters to apply index {target_idx}"
        );
        thread::sleep(Duration::from_millis(30));
    }

    // Verify all 3 voters hold byte-identical spans (identical generated trace_id, span_id, start_ns, end_ns).
    let span_sql =
        "SELECT trace_id, span_id, name, model, start_ns, end_ns FROM spans ORDER BY name, span_id";
    let voter0_spans = dbs[0].query(span_sql).unwrap().rows;
    assert_eq!(voter0_spans.len(), 2, "expected 2 spans on voter 0");
    assert_eq!(voter0_spans[0][2].as_str(), Some("auto_span"));
    assert_eq!(voter0_spans[0][3].as_str(), Some("gpt-4o"));
    assert_eq!(voter0_spans[1][0].as_str(), Some(tid_explicit));
    assert_eq!(voter0_spans[1][2].as_str(), Some("llm_gen"));
    for (i, db_i) in dbs.iter().enumerate().skip(1) {
        let vi_spans = db_i.query(span_sql).unwrap().rows;
        assert_eq!(
            voter0_spans, vi_spans,
            "voter {i} spans diverged from voter 0"
        );
    }

    // Verify all 3 voters hold byte-identical scores (identical score_id, rand() value, created_ns)
    // and ZERO rows from the failed multi-row score insert.
    let score_sql =
        "SELECT score_id, trace_id, name, value, created_ns FROM scores ORDER BY score_id";
    let voter0_scores = dbs[0].query(score_sql).unwrap().rows;
    assert_eq!(
        voter0_scores.len(),
        1,
        "expected exactly 1 score (failed multi-row insert must leave zero rows)"
    );
    assert_eq!(voter0_scores[0][1].as_str(), Some(tid_explicit));
    assert_eq!(voter0_scores[0][2].as_str(), Some("acc"));
    for (i, db_i) in dbs.iter().enumerate().skip(1) {
        let vi_scores = db_i.query(score_sql).unwrap().rows;
        assert_eq!(
            voter0_scores, vi_scores,
            "voter {i} scores diverged from voter 0"
        );
    }

    for n in &nodes {
        n.stop();
    }
}

#[test]
fn multiraft_clickhouse_http_readonly_session_and_params_enforced_for_builtin_inserts() {
    let base = TempDirGuard::new("multiraft_ch_readonly");
    let shard_id = 0u32;

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            base.path().join(format!("node_{node_id}_raft")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaftClusterNode"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let db_dir = base.path().join(format!("node_{}_db", node.node_id()));
        fs::create_dir_all(&db_dir).unwrap();
        let db = Arc::new(TrajectDb::open(test_db_cfg(&db_dir)).unwrap());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != node.node_id())
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(shard_id, peers, Arc::clone(&db), None)
            .expect("attach shard");
        dbs.push(db);
    }

    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let has_leader = nodes.iter().any(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        if has_leader {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        thread::sleep(Duration::from_millis(30));
    }

    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id,
            raft_addr: n.addr().to_string(),
            http_addr: n.addr().to_string(),
        })
        .collect();
    let mut shard_map = HashMap::new();
    shard_map.insert(shard_id, endpoints);
    let router = ShardLeaderRouter::with_replicas(shard_map, None, "localhost");

    // 1. Latch ClickHouse session `ro_sess` to readonly = 1 across the 3-voter shard.
    let set_ro = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/".into(),
            "session_id=ro_sess".into(),
            b"SET readonly = 1",
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("SET readonly = 1");
    assert_eq!(set_ro.http_status, Some(200));

    // Wait for all 3 voters to apply SET readonly = 1.
    let apply_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.last_applied >= set_ro.index)
        }) {
            break;
        }
        assert!(Instant::now() < apply_deadline);
        thread::sleep(Duration::from_millis(25));
    }

    let tid = "77777777777777777777777777777777";
    // 2. Session-readonly INSERT INTO spans must be rejected!
    let ro_span = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/".into(),
        "session_id=ro_sess".into(),
        format!("INSERT INTO spans (trace_id, name) VALUES ('{tid}', 'forbidden_span')").as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        ro_span.is_err() || ro_span.as_ref().is_ok_and(|r| r.http_status == Some(403)),
        "session readonly=1 must reject INSERT INTO spans, got {ro_span:?}"
    );

    // 3. Session-readonly INSERT INTO scores must be rejected!
    let ro_score = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/".into(),
        "session_id=ro_sess".into(),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid}', 'forbid', 1.0)")
            .as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        ro_score.is_err() || ro_score.as_ref().is_ok_and(|r| r.http_status == Some(403)),
        "session readonly=1 must reject INSERT INTO scores, got {ro_score:?}"
    );

    // 4. Inline `SETTINGS readonly = 1` on a writable session must also be rejected!
    let inline_ro = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/".into(),
        String::new(),
        format!(
            "INSERT INTO spans (trace_id, name) VALUES ('{tid}', 'inline_ro_span') SETTINGS readonly = 1"
        )
        .as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        inline_ro.is_err() || inline_ro.as_ref().is_ok_and(|r| r.http_status == Some(403)),
        "inline SETTINGS readonly = 1 must reject INSERT INTO spans, got {inline_ro:?}"
    );

    // 5. Writable parameterized ClickHouse POST / with trailing FORMAT succeeds identically on all 3 voters!
    let ok_param = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/".into(),
            "param_sname=ch_param_span".into(),
            format!(
                "INSERT INTO spans (trace_id, name, start_ns) VALUES ('{tid}', {{sname:String}}, toUnixTimestamp64Nano(now64())) FORMAT JSON"
            )
            .as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("writable parameterized ClickHouse INSERT INTO spans");
    assert_eq!(ok_param.http_status, Some(200));

    let apply_deadline2 = Instant::now() + Duration::from_secs(10);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.last_applied >= ok_param.index)
        }) {
            break;
        }
        assert!(Instant::now() < apply_deadline2);
        thread::sleep(Duration::from_millis(25));
    }

    let v0_spans = dbs[0]
        .query("SELECT trace_id, span_id, name, start_ns FROM spans")
        .unwrap()
        .rows;
    assert_eq!(v0_spans.len(), 1, "only the non-readonly parameterized span may exist");
    assert_eq!(v0_spans[0][2].as_str(), Some("ch_param_span"));
    for (i, db_i) in dbs.iter().enumerate().skip(1) {
        let vi_spans = db_i
            .query("SELECT trace_id, span_id, name, start_ns FROM spans")
            .unwrap()
            .rows;
        assert_eq!(v0_spans, vi_spans, "voter {i} diverged on ClickHouse POST / insert");
    }
    for db_i in &dbs {
        let sc_cnt = db_i.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64();
        assert_eq!(sc_cnt, Some(0), "readonly score insert must leave zero rows");
    }

    for n in &nodes {
        n.stop();
    }
}

#[test]
fn stateless_s3_time_windowed_limit_preserves_out_of_window_partial_update() {
    let s3_dir = TempDirGuard::new("s3_out_of_window_partial");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = |node: &str| {
        StatelessS3Config::new("partial-window", s3_dir.path().join(node))
            .with_manifest_poll_ttl_ms(0)
    };
    let tid = "88888888888888888888888888888888";
    let sid = "9999999999999999";

    // Segment 1: v1 has start_ns strictly inside [1_700_000_000_000_000_000, 1_700_000_010_000_000_000].
    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"windowed_llm","model":"gpt-5","start_ns":1700000001000000000,"end_ns":1700000002000000000,"_version":1}}"#
    ));
    // Segment 2: partial v2 omits start_ns (gets synthetic wall-clock ~1.79e18 outside the query window!).
    let v2 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","output_text":"merged_out","_version":2}}"#
    ));

    let writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
    writer.ingest_spans_lww(vec![v1]).unwrap();
    writer.flush().unwrap();
    writer.ingest_spans_lww(vec![v2]).unwrap();
    writer.flush().unwrap();
    drop(writer);

    let reader = TrajectDb::open(
        test_db_cfg(&s3_dir.path().join("reader_db"))
            .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
            .with_read_only(true),
    )
    .unwrap();

    let bounded = reader
        .query("SELECT name, model, output_text, status, start_ns FROM spans WHERE start_ns >= 1700000000000000000 AND start_ns <= 1700000010000000000 LIMIT 10")
        .unwrap();
    let unbounded = reader
        .query("SELECT name, model, output_text, status, start_ns FROM spans WHERE start_ns >= 1700000000000000000 AND start_ns <= 1700000010000000000")
        .unwrap();
    assert_eq!(
        bounded.rows.len(),
        1,
        "time-windowed LIMIT query must not drop span updated by out-of-window partial v2"
    );
    assert_eq!(bounded.rows, unbounded.rows);
    assert_eq!(bounded.rows[0][0].as_str(), Some("windowed_llm"));
    assert_eq!(bounded.rows[0][1].as_str(), Some("gpt-5"));
    assert_eq!(bounded.rows[0][2].as_str(), Some("merged_out"));
    assert_eq!(bounded.rows[0][3].as_str(), Some("OK"));
    assert_eq!(bounded.rows[0][4].as_i64(), Some(1_700_000_001_000_000_000));

    // Also verify `StatelessS3Reader::read_spans_bounded_remote` directly (newest-first segment scan).
    let direct_reader = trajectdb::storage::stateless_ingest::StatelessS3Reader::new(
        Arc::clone(&store),
        s3_cfg("direct_reader"),
    )
    .unwrap();
    let direct_bounded = direct_reader
        .read_spans_bounded_remote(
            Some(1_700_000_000_000_000_000),
            Some(1_700_000_010_000_000_000),
            10,
        )
        .unwrap();
    assert_eq!(
        direct_bounded.len(),
        1,
        "read_spans_bounded_remote must retain out-of-window partial v2 when merged start_ns is in window"
    );
    assert_eq!(direct_bounded[0].name, "windowed_llm");
    assert_eq!(direct_bounded[0].model, "gpt-5");
    assert_eq!(
        direct_bounded[0]
            .attributes
            .get("output_text")
            .and_then(|v| v.as_str()),
        Some("merged_out")
    );
    assert_eq!(direct_bounded[0].status, SpanStatus::Ok);
    assert_eq!(direct_bounded[0].start_ns, 1_700_000_001_000_000_000);
}

#[test]
fn lww_tombstone_watermark_blocks_pre_delete_field_resurrection_on_partial_updates() {
    let dir = TempDirGuard::new("tombstone_barrier");
    let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
    let tid = "abababababababababababababababab";
    let sid = "cdcdcdcdcdcdcdcd";

    // Write v1 with pre-delete fields, then flush to segment 1.
    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"pre_delete_name","model":"old_model","start_ns":1700000001000000000,"input_tokens":77,"_version":1}}"#
    ));
    db.ingest_spans(vec![v1.clone()]).unwrap();
    db.flush().unwrap();

    // Tombstone at v2 (deletes v1 and records v2 watermark in lww_tombstones).
    let v2_del = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
    ));
    db.ingest_spans_lww(vec![v2_del]).unwrap();

    // Re-append an older uncompacted v1 copy via plain ingest (simulating an uncompacted
    // segment or out-of-order replay while v2 exists only in `lww_tombstones`), then append
    // partial v3 and partial v4 after the tombstone.
    db.ingest_spans(vec![v1]).unwrap();
    let v3 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":3}}"#
    ));
    db.ingest_spans(vec![v3]).unwrap();

    // Read-time SQL dedup + get_trace must honour the v2 watermark barrier and NOT resurrect v1!
    let pre_v4 = db
        .query(&format!(
            "SELECT name, model, input_tokens, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(pre_v4.rows.len(), 1);
    assert_eq!(pre_v4.rows[0][0].as_str(), Some(""), "v2 tombstone watermark must block v1 name");
    assert_eq!(pre_v4.rows[0][1].as_str(), Some(""), "v2 tombstone watermark must block v1 model");
    assert_eq!(pre_v4.rows[0][2].as_i64(), Some(0), "v2 tombstone watermark must block v1 tokens");
    assert_eq!(pre_v4.rows[0][3].as_str(), Some("OK"));

    // Now ingest partial v4 through ingest_spans_lww -> must merge v3 but NOT cross v2 into v1!
    let v4 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output_text":"post_resurrect","_version":4}}"#
    ));
    db.ingest_spans_lww(vec![v4]).unwrap();

    let post_v4 = db
        .query(&format!(
            "SELECT name, model, input_tokens, status, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(post_v4.rows.len(), 1);
    assert_eq!(post_v4.rows[0][0].as_str(), Some(""));
    assert_eq!(post_v4.rows[0][1].as_str(), Some(""));
    assert_eq!(post_v4.rows[0][2].as_i64(), Some(0));
    assert_eq!(post_v4.rows[0][3].as_str(), Some("OK"));
    assert_eq!(post_v4.rows[0][4].as_str(), Some("post_resurrect"));

    let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
    assert_eq!(hydrated.len(), 1);
    let root_sp = &hydrated[0];
    assert_eq!(root_sp.name, "");
    assert_eq!(root_sp.model, "");
    assert_eq!(root_sp.input_tokens, 0);
    assert_eq!(root_sp.status, SpanStatus::Ok);
    assert_eq!(root_sp.output_text, "post_resurrect");
}

fn post_spans_http(db: &TrajectDb, body: &str) -> (u16, String) {
    let resp = trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: String::new(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: body.as_bytes().to_vec(),
        },
    );
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

#[test]
fn covers_older_part_checks_masks_attrs_and_clears() {
    let tid = "11111111111111111111111111111111";
    let sid = "2222222222222222";

    let part_a = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm","start_ns":1700000001000000000,"attributes":{{"tier":"gold","env":"prod"}}}}"#
    ));
    let part_b = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"done","end_ns":1700000005000000000}}"#
    ));
    assert!(!part_b.covers_older_part(&part_a));
    assert!(!part_a.covers_older_part(&part_b));

    // Same fields + same attributes (or explicitly cleared attribute counts as present).
    let covers_with_clear = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm2","start_ns":1700000002000000000,"attributes":{{"tier":null,"env":"staging"}}}}"#
    ));
    assert!(covers_with_clear.covers_older_part(&part_a));

    // Missing an older cleared attribute means not covered.
    let lacks_clear = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm3","start_ns":1700000003000000000,"attributes":{{"env":"prod"}}}}"#
    ));
    assert!(!lacks_clear.covers_older_part(&covers_with_clear));

    // Complete/wholesale span always covers any partial span; partial span never covers wholesale.
    let wholesale = Span {
        trace_id: TraceId::parse_flexible(tid).unwrap(),
        span_id: SpanId::parse_flexible(sid).unwrap(),
        name: "whole".into(),
        start_ns: 1_700_000_001_000_000_000,
        end_ns: 1_700_000_002_000_000_000,
        ..Span::default()
    };
    assert!(wholesale.covers_older_part(&part_a));
    assert!(wholesale.covers_older_part(&covers_with_clear));
    assert!(!part_a.covers_older_part(&wholesale));
}

#[test]
fn two_unflushed_parts_survive_reopen() {
    let dir = TempDirGuard::new("two_unflushed_parts");
    let tid = "1234567890abcdef1234567890abcdef";
    let sid_plain = "1111222233334444";
    let sid_no_ts = "1111222233334445";
    let sid_v7 = "1111222233334446";

    let q_plain = format!(
        "SELECT name, model, session_id, input_text, output_text, start_ns, end_ns, duration_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_plain}'"
    );
    let q_no_ts = format!(
        "SELECT name, model, output_text, start_ns, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_no_ts}'"
    );
    let q_v7 = format!(
        "SELECT name, model, session_id, input_text, output_text, start_ns, end_ns, duration_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_v7}'"
    );

    let live_plain;
    let live_no_ts;
    let live_v7;
    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();

        // Plain two-part HTTP POST /api/v1/spans (no _version).
        let (st1, b1) = post_spans_http(
            &db,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_plain}","name":"agent_turn","model":"gpt-5","session_id":"sess-wal-01","input":"summarize quarterly results","start_ns":1700000001000000000,"attributes":{{"project_id":"tenant_a","tier":"gold","stage":"start"}}}}"#
            ),
        );
        assert_eq!(st1, 201, "plain part 1 failed: {b1}");
        let (st2, b2) = post_spans_http(
            &db,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_plain}","output":"quarterly revenue grew 18%","end_ns":1700000005000000000,"status":"OK","attributes":{{"project_id":"tenant_a","stage":"complete"}}}}"#
            ),
        );
        assert_eq!(st2, 201, "plain part 2 failed: {b2}");

        // Part 2 omits both start_ns and end_ns: arrival timestamp must not overwrite Part 1's start_ns.
        let (st3, b3) = post_spans_http(
            &db,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_no_ts}","name":"follow_up","model":"gpt-5-mini","start_ns":1700000010000000000}}"#
            ),
        );
        assert_eq!(st3, 201, "no_ts part 1 failed: {b3}");
        let (st4, b4) = post_spans_http(
            &db,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_no_ts}","output":"done_without_ts","status":"OK"}}"#
            ),
        );
        assert_eq!(st4, 201, "no_ts part 2 failed: {b4}");

        // Same explicit _version: 7 on both parts.
        let (st5, b5) = post_spans_http(
            &db,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_v7}","name":"v7_turn","model":"claude-4","session_id":"sess-v7","input":"v7 prompt body","start_ns":1700000020000000000,"_version":7,"attributes":{{"project_id":"tenant_a","tier":"silver"}}}}"#
            ),
        );
        assert_eq!(st5, 201, "v7 part 1 failed: {b5}");
        let (st6, b6) = post_spans_http(
            &db,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_v7}","output":"v7 output body","end_ns":1700000026000000000,"status":"OK","_version":7,"attributes":{{"project_id":"tenant_a"}}}}"#
            ),
        );
        assert_eq!(st6, 201, "v7 part 2 failed: {b6}");

        live_plain = db.query(&q_plain).unwrap().rows;
        live_no_ts = db.query(&q_no_ts).unwrap().rows;
        live_v7 = db.query(&q_v7).unwrap().rows;
        assert_eq!(live_plain.len(), 1);
        assert_eq!(live_plain[0][0].as_str(), Some("agent_turn"));
        assert_eq!(live_plain[0][1].as_str(), Some("gpt-5"));
        assert_eq!(live_plain[0][2].as_str(), Some("sess-wal-01"));
        assert!(live_plain[0][3]
            .as_str()
            .is_some_and(|s| s.contains("summarize quarterly results")));
        assert_eq!(live_plain[0][4].as_str(), Some("quarterly revenue grew 18%"));
        assert_eq!(live_plain[0][5].as_i64(), Some(1_700_000_001_000_000_000));
        assert_eq!(live_plain[0][6].as_i64(), Some(1_700_000_005_000_000_000));
        assert_eq!(live_plain[0][7].as_i64(), Some(4_000_000_000));
        assert_eq!(live_plain[0][8].as_str(), Some("OK"));

        assert_eq!(live_no_ts.len(), 1);
        assert_eq!(live_no_ts[0][3].as_i64(), Some(1_700_000_010_000_000_000));
        assert_eq!(live_no_ts[0][4].as_i64(), Some(1_700_000_010_000_000_000));

        assert_eq!(live_v7.len(), 1);
        assert_eq!(live_v7[0][0].as_str(), Some("v7_turn"));
        assert_eq!(live_v7[0][1].as_str(), Some("claude-4"));
        assert_eq!(live_v7[0][7].as_i64(), Some(6_000_000_000));
        // Drop WITHOUT calling flush().
    }

    // Reopen without flush -> verify exact parity with live reads, plus 3rd partial update & flush.
    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert_eq!(reopened.query(&q_plain).unwrap().rows, live_plain);
        assert_eq!(reopened.query(&q_no_ts).unwrap().rows, live_no_ts);
        assert_eq!(reopened.query(&q_v7).unwrap().rows, live_v7);

        let hydrated = reopened.get_trace_spans_hydrated_by_str(tid).unwrap();
        let sp_plain = hydrated
            .iter()
            .find(|s| s.span_id.to_hex() == sid_plain)
            .expect("plain span hydrated after reopen");
        assert_eq!(
            sp_plain.attributes.get("tier").and_then(|v| v.as_str()),
            Some("gold")
        );
        assert_eq!(
            sp_plain.attributes.get("stage").and_then(|v| v.as_str()),
            Some("complete")
        );
        let sp_v7 = hydrated
            .iter()
            .find(|s| s.span_id.to_hex() == sid_v7)
            .expect("v7 span hydrated after reopen");
        assert_eq!(
            sp_v7.attributes.get("tier").and_then(|v| v.as_str()),
            Some("silver")
        );

        // Fulltext index built at reopen must see both Part 1 input-only and Part 2 output-only terms.
        let ft_part1_hits = reopened
            .query(&format!(
                "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'summarize'"
            ))
            .unwrap()
            .rows;
        assert_eq!(
            ft_part1_hits.len(),
            1,
            "Part 1-only token 'summarize' must be searchable after reopen"
        );
        let ft_part2_hits = reopened
            .query(&format!(
                "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'revenue'"
            ))
            .unwrap()
            .rows;
        assert_eq!(
            ft_part2_hits.len(),
            1,
            "Part 2-only token 'revenue' must be searchable after reopen"
        );

        let (st7, b7) = post_spans_http(
            &reopened,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_plain}","cost_usd":0.12,"attributes":{{"project_id":"tenant_a"}}}}"#
            ),
        );
        assert_eq!(st7, 201, "part 3 failed: {b7}");
        reopened.flush().unwrap();
    }

    // Reopen after flush -> all fields and the post-reopen 3rd part persist.
    {
        let post_flush = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert_eq!(post_flush.query(&q_plain).unwrap().rows, live_plain);
        assert_eq!(post_flush.query(&q_no_ts).unwrap().rows, live_no_ts);
        assert_eq!(post_flush.query(&q_v7).unwrap().rows, live_v7);
        let cost = post_flush
            .query(&format!(
                "SELECT cost_usd FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_plain}'"
            ))
            .unwrap()
            .rows[0][0]
            .as_f64()
            .unwrap();
        assert!((cost - 0.12).abs() < 1e-9);
    }
}

#[test]
fn merged_write_replays_to_one_row() {
    let dir = TempDirGuard::new("merged_write_one_row");
    let tid = "2234567890abcdef1234567890abcdef";
    let sid = "2111222233334444";

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let part_a = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"agent_call","model":"gpt-5","start_ns":1700000001000000000,"attributes":{{"tier":"gold"}}}}"#
        ));
        let part_p = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_out","end_ns":1700000005000000000,"status":"OK"}}"#
        ));
        let merged_lww = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","finish_reason":"stop"}}"#
        ));
        db.ingest_spans(vec![part_a]).unwrap();
        db.ingest_spans(vec![part_p]).unwrap();
        db.ingest_spans_lww(vec![merged_lww]).unwrap();
        // Drop WITHOUT calling flush(): WAL holds A, P, and the merged row carrying finish_reason="stop".
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let before = reopened
            .query(&format!(
                "SELECT name, model, output_text, finish_reason FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0][0].as_str(), Some("agent_call"));
        assert_eq!(before[0][1].as_str(), Some("gpt-5"));
        assert_eq!(before[0][2].as_str(), Some("partial_out"));
        assert_eq!(before[0][3].as_str(), Some("stop"));

        reopened
            .query("DELETE FROM spans WHERE finish_reason = 'stop'")
            .unwrap();
        let after = reopened
            .query(&format!(
                "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert!(
            after.is_empty(),
            "covered parts A and P must not remain after deleting the merged row: {after:?}"
        );
    }
}

#[test]
fn follower_row_delete_keeps_other_part() {
    let leader_dir = TempDirGuard::new("follower_del_leader");
    let follower_dir = TempDirGuard::new("follower_del_follower");
    let tid = "4234567890abcdef1234567890abcdef";
    let sid = "4111222233334444";

    let query = format!(
        "SELECT name, input_text, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
    );

    let leader_rows;
    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        let part_a = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"part_a_name","input":"keep_prompt","status":"UNSET","start_ns":1700000001000000000}}"#
        ));
        let part_p = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"deleted_output","end_ns":1700000005000000000,"status":"OK"}}"#
        ));
        leader.ingest_spans(vec![part_a]).unwrap();
        leader.ingest_spans(vec![part_p]).unwrap();
        leader
            .query("DELETE FROM spans WHERE status = 'OK'")
            .unwrap();

        leader_rows = leader.query(&query).unwrap().rows;
        assert_eq!(leader_rows.len(), 1);
        assert_eq!(leader_rows[0][0].as_str(), Some("part_a_name"));
        assert!(leader_rows[0][1]
            .as_str()
            .is_some_and(|s| s.contains("keep_prompt")));
        assert_eq!(leader_rows[0][2].as_str(), Some(""));
        assert_ne!(leader_rows[0][3].as_str(), Some("OK"));

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        // Drop follower WITHOUT calling flush() so WAL replays A, P, and SpanDelete.
    }

    {
        let reopened_follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        let follower_rows = reopened_follower.query(&query).unwrap().rows;
        assert_eq!(
            follower_rows, leader_rows,
            "reopened follower must match leader and retain A without deleted part P"
        );
    }
}

#[test]
fn user_purge_takes_all_parts() {
    let leader_dir = TempDirGuard::new("user_purge_leader");
    let live_follower_dir = TempDirGuard::new("user_purge_live_follower");
    let follower_dir = TempDirGuard::new("user_purge_follower");
    let tid_a = "6234567890abcdef1234567890abcdef";
    let sid_a = "6111222233334444";
    let tid_b = "7234567890abcdef1234567890abcdef";
    let sid_b = "7111222233334444";
    let tid_c = "7834567890abcdef1234567890abcdef";
    let sid_c = "7811222233334444";
    let tid_bob = "8234567890abcdef1234567890abcdef";
    let sid_bob = "8111222233334444";

    let q = |tid: &str| {
        format!(
            "SELECT span_id, name, user_id, input_text, output_text FROM spans WHERE trace_id = '{tid}'"
        )
    };

    let leader_a;
    let leader_b;
    let leader_c;
    let leader_bob;
    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let live_follower = TrajectDb::open(test_db_cfg(live_follower_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        // Span A: Part 1 carries user_id="alice" + input; Part 2 omits user_id and adds output.
        let a_p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid_a}","span_id":"{sid_a}","user_id":"alice","name":"alice_span_1","input":"alice secret prompt 1","start_ns":1700000001000000000}}"#
        ));
        let a_p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid_a}","span_id":"{sid_a}","output":"untagged output 1","end_ns":1700000005000000000,"status":"OK"}}"#
        ));
        // Span B: Part 1 omits user_id + carries input; Part 2 sets user_id="alice" + output.
        let b_p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid_b}","span_id":"{sid_b}","name":"untagged_span_2","input":"untagged prompt 2","start_ns":1700000002000000000}}"#
        ));
        let b_p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid_b}","span_id":"{sid_b}","user_id":"alice","output":"alice secret output 2","end_ns":1700000006000000000,"status":"OK"}}"#
        ));
        // Span C: Both parts carry user_id="alice" -> both parts must be removed on leader and follower.
        let c_p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid_c}","span_id":"{sid_c}","user_id":"alice","name":"alice_both_parts","input":"alice both prompt","start_ns":1700000002500000000}}"#
        ));
        let c_p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid_c}","span_id":"{sid_c}","user_id":"alice","output":"alice both output","end_ns":1700000006500000000,"status":"OK"}}"#
        ));
        // Bystander Bob span must remain intact.
        let bob = parse_span(&format!(
            r#"{{"trace_id":"{tid_bob}","span_id":"{sid_bob}","user_id":"bob","name":"bob_span","input":"bob prompt","output":"bob output","start_ns":1700000003000000000}}"#
        ));

        leader
            .ingest_spans(vec![a_p1, b_p1, c_p1, bob])
            .unwrap();
        leader.ingest_spans(vec![a_p2, b_p2, c_p2]).unwrap();
        let lsn_before_purge = leader.wal_last_lsn();
        live_follower
            .apply_replicated_wal_entries(leader.wal_entries_since(0, 10_000).unwrap())
            .unwrap();
        leader.delete_user_data("alice").unwrap();
        live_follower
            .apply_replicated_wal_entries(
                leader.wal_entries_since(lsn_before_purge, 10_000).unwrap(),
            )
            .unwrap();

        // Capture exact running-leader row-by-row purge results.
        leader_a = leader.query(&q(tid_a)).unwrap().rows;
        leader_b = leader.query(&q(tid_b)).unwrap().rows;
        leader_c = leader.query(&q(tid_c)).unwrap().rows;
        leader_bob = leader.query(&q(tid_bob)).unwrap().rows;

        // Running server judges each stored row by itself:
        // - Span A keeps untagged Part 2 (output only), drops Part 1 (user_id="alice").
        assert_eq!(leader_a.len(), 1);
        assert_eq!(leader_a[0][3].as_str(), Some(""));
        assert_eq!(leader_a[0][4].as_str(), Some("untagged output 1"));
        // - Span B keeps untagged Part 1 (input only), drops Part 2 (user_id="alice").
        assert_eq!(leader_b.len(), 1);
        assert!(leader_b[0][3].as_str().is_some_and(|s| s.contains("untagged prompt 2")));
        assert_eq!(leader_b[0][4].as_str(), Some(""));
        // - Span C drops both parts.
        assert!(leader_c.is_empty());

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        // Drop follower WITHOUT calling flush() so WAL replays all parts + GdprPurgeUser.
    }

    for (label, path) in [
        ("restarted_leader", leader_dir.path()),
        ("restarted_live_follower", live_follower_dir.path()),
        ("restarted_lagging_follower", follower_dir.path()),
    ] {
        let reopened = TrajectDb::open(test_db_cfg(path)).unwrap();
        assert_eq!(
            reopened.query(&q(tid_a)).unwrap().rows,
            leader_a,
            "{label} must match running leader row-by-row for Span A"
        );
        assert_eq!(
            reopened.query(&q(tid_b)).unwrap().rows,
            leader_b,
            "{label} must match running leader row-by-row for Span B"
        );
        assert_eq!(
            reopened.query(&q(tid_c)).unwrap().rows,
            leader_c,
            "{label} must remove both alice-tagged parts for Span C"
        );
        assert_eq!(reopened.query(&q(tid_bob)).unwrap().rows, leader_bob);

        // Vacuum after reopen must preserve the surviving untagged part's payload on both Span A and Span B.
        reopened.vacuum().unwrap();
        assert_eq!(reopened.query(&q(tid_a)).unwrap().rows, leader_a);
        assert_eq!(reopened.query(&q(tid_b)).unwrap().rows, leader_b);
    }
}

#[test]
fn late_row_below_delete_stays_hidden() {
    let dir = TempDirGuard::new("late_row_below_delete");
    let tid = "9234567890abcdef1234567890abcdef";
    let sid_reborn = "9111222233334444";
    let sid_deleted = "9111222233334445";

    let q_reborn = format!(
        "SELECT name, model, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_reborn}'"
    );
    let q_deleted = format!(
        "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_deleted}'"
    );

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();

        // Span 1: v1 live row + v2 delete mark, then flush() so the delete mark is durable.
        let v1_before = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn}","name":"before_delete","model":"gpt-5","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let v2_del = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn}","is_deleted":true,"_version":2}}"#
        ));
        // Span 2: v1 live row + v2 delete mark flushed with no higher-version write after.
        let v1_del_only = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_deleted}","name":"deleted_span","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let v2_del_only = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_deleted}","is_deleted":true,"_version":2}}"#
        ));
        db.ingest_spans(vec![v1_before, v1_del_only]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![v2_del, v2_del_only]).unwrap();
        db.flush().unwrap();

        // Now write a later partial row at a higher version (_version: 3), plus a late v1 row below the delete.
        let v3_part = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn}","output":"v3_after_delete","end_ns":1700000005000000000,"status":"OK","_version":3}}"#
        ));
        let v1_late_reborn = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn}","name":"late_v1_below_delete","model":"stale-model","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let v1_late_deleted = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_deleted}","output":"late_v1","status":"OK","_version":1}}"#
        ));
        db.ingest_spans(vec![v3_part]).unwrap();
        db.ingest_spans(vec![v1_late_reborn, v1_late_deleted]).unwrap();

        let live_reborn = db.query(&q_reborn).unwrap().rows;
        assert_eq!(live_reborn.len(), 1);
        assert_eq!(live_reborn[0][0].as_str(), Some(""));
        assert_eq!(live_reborn[0][1].as_str(), Some(""));
        assert_eq!(live_reborn[0][2].as_str(), Some("v3_after_delete"));
        assert_eq!(live_reborn[0][3].as_str(), Some("OK"));
        assert!(db.query(&q_deleted).unwrap().rows.is_empty());
        // Drop WITHOUT calling flush().
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let rows = reopened.query(&q_reborn).unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0][0].as_str(),
            Some(""),
            "late lower-version row below delete mark must stay hidden behind higher-version partial row on reopen: {rows:?}"
        );
        assert_eq!(rows[0][1].as_str(), Some(""));
        assert_eq!(rows[0][2].as_str(), Some("v3_after_delete"));
        assert_eq!(rows[0][3].as_str(), Some("OK"));
        assert!(
            reopened.query(&q_deleted).unwrap().rows.is_empty(),
            "deleted span with late lower-version partial row must stay hidden on reopen"
        );
        reopened.flush().unwrap();
    }

    {
        let post_flush = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let rows = post_flush.query(&q_reborn).unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_str(), Some(""));
        assert_eq!(rows[0][1].as_str(), Some(""));
        assert_eq!(rows[0][2].as_str(), Some("v3_after_delete"));
        assert_eq!(rows[0][3].as_str(), Some("OK"));
        assert!(post_flush.query(&q_deleted).unwrap().rows.is_empty());
    }
}

#[test]
fn cross_segment_intermediate_version_beats_late_lower_wal_row() {
    let dir = TempDirGuard::new("cross_seg_ver_order");
    let tid = "a234567890abcdef1234567890abcdef";
    let sid = "a111222233334444";

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let v5_flushed = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v5_new","model":"m5","start_ns":1700000001000000000,"_version":5}}"#
        ));
        db.ingest_spans(vec![v5_flushed]).unwrap();
        db.flush().unwrap();

        let v6_partial = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"v6_out","end_ns":1700000006000000000,"status":"OK","_version":6}}"#
        ));
        let v1_stale = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v1_stale","model":"m1","start_ns":1700000000000000000,"_version":1}}"#
        ));
        db.ingest_spans(vec![v6_partial]).unwrap();
        db.ingest_spans(vec![v1_stale]).unwrap();
        // Drop WITHOUT calling flush().
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let rows = reopened
            .query(&format!(
                "SELECT name, model, output_text, start_ns, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_str(), Some("v5_new"));
        assert_eq!(rows[0][1].as_str(), Some("m5"));
        assert_eq!(rows[0][2].as_str(), Some("v6_out"));
        assert_eq!(rows[0][3].as_i64(), Some(1_700_000_001_000_000_000));
        assert_eq!(rows[0][4].as_i64(), Some(1_700_000_006_000_000_000));
        assert_eq!(rows[0][5].as_str(), Some("OK"));
    }
}
