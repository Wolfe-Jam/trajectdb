//! End-to-End Test Suite for v0.10:
//! 1. Unified Atomic `BACKUP` -> `verify_backup` -> `RESTORE` across ALL stores (spans, scores,
//!    disk-backed `.ctseg` custom tables with evolved schemas, incremental MVs, dictionaries,
//!    and `spans`/`scores` extension columns), including BLAKE3 tamper rejection and stale-file cleanup.
//! 2. `TrajectDb::alter_builtin_{add,modify,rename,clear,drop}_column` lifecycle, RBAC enforcement,
//!    cold-restart persistence, and Stateless S3 pod sync (`stateless_state/builtin_schema_extensions.json`
//!    + recursive `catalog_bundle.json`).
//! 3. Coordinator + Multi-Raft cluster DDL broadcast & follower replay for `ALTER TABLE ADD COLUMN`,
//!    `RENAME COLUMN`, `ALTER TABLE UPDATE WHERE`, `UPDATE ... SET ... WHERE`, `RENAME TABLE`,
//!    and `TRUNCATE TABLE`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    is_cluster_broadcast_ddl, parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{BuiltinColumnExtension, DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::RoleDef;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::backup::{restore_backup, verify_backup};
use trajectdb::storage::custom_tables::{
    AddColumnPosition, CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::dictionaries::{DictKey, DictValue};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v10_{tag}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::create_dir_all(&dir);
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

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct && !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write body");
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read response");
    let resp_str = String::from_utf8_lossy(&resp).to_string();
    let mut parts = resp_str.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let resp_body = parts.next().unwrap_or("").to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body)
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir src") {
        let entry = entry.expect("entry");
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target);
        } else {
            fs::copy(&p, &target).expect("copy file");
        }
    }
}

fn make_span(name: &str, model: &str, cost_usd: f64, prompt_ver: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "prompt_version".into(),
        JsonValue::String(prompt_ver.to_string()),
    );
    attrs.insert("tier".into(), JsonValue::String("enterprise".into()));
    let now = now_unix_nanos();
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        provider: "openai".into(),
        model: model.to_string(),
        user_id: "u_backup".into(),
        start_ns: now,
        end_ns: now + 15_000_000,
        status: SpanStatus::Ok,
        input_tokens: 120,
        output_tokens: 80,
        cost_usd,
        attributes: attrs,
        ..Span::default()
    }
}

fn make_role(name: &str, is_superuser: bool, can_write: bool) -> RoleDef {
    RoleDef {
        role_name: name.to_string(),
        is_superuser,
        can_write,
        can_admin: is_superuser,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    }
}

// ============================================================================
// Test 1: Unified Atomic BACKUP -> verify_backup -> RESTORE Across ALL Stores
// ============================================================================

#[test]
fn test_01_unified_atomic_backup_verify_and_restore_all_stores() {
    let src_dir = TempDirGuard::new("bkp_src");
    let bkp_dir = TempDirGuard::new("bkp_snap");
    let tampered_bkp_dir = TempDirGuard::new("bkp_tampered");
    let restore_dir = TempDirGuard::new("bkp_restore");

    let db = TrajectDb::open(DbConfig::new(src_dir.path())).expect("open src db");
    // Small memtable threshold so custom_tables produces real on-disk `.ctseg` segments
    // while ALSO leaving unflushed memtable rows for `backup_to` to flush atomically!
    db.custom_tables().set_memtable_max_rows(3);

    // 1. Register built-in `spans` & `scores` typed extension columns (including a renamed col).
    let mut prompt_ext = BuiltinColumnExtension::new("prompt_version", CustomColType::String);
    prompt_ext.default_value = Some(JsonValue::String("v1".into()));
    db.alter_builtin_add_column("spans", prompt_ext, false, None)
        .expect("add spans.prompt_version");

    let mut tier_ext = BuiltinColumnExtension::new("tier", CustomColType::String);
    tier_ext.default_value = Some(JsonValue::String("free".into()));
    db.alter_builtin_add_column("spans", tier_ext, false, None)
        .expect("add spans.tier");
    db.alter_builtin_rename_column("spans", "tier", "pricing_tier", false, None)
        .expect("rename spans.tier -> pricing_tier");

    let mut score_ext = BuiltinColumnExtension::new(
        "judge_model",
        CustomColType::Nullable(Box::new(CustomColType::String)),
    );
    score_ext.default_value = Some(JsonValue::String("gpt-4o".into()));
    db.alter_builtin_add_column("scores", score_ext, false, None)
        .expect("add scores.judge_model");

    // 2. Create incremental `AggregatingMergeTree` Materialized View on `spans` BEFORE ingesting spans.
    db.query(
        "CREATE MATERIALIZED VIEW mv_model_costs \
         ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, countState() AS span_cnt, sumState(cost_usd) AS total_cost \
         FROM spans GROUP BY model",
    )
    .expect("create incremental MV");

    // 3. Ingest spans + eval scores (leaving them in memtable/WAL to verify `backup_to` flushes!).
    let sp1 = make_span("gen_1", "gpt-4o", 0.15, "v2");
    let sp2 = make_span("gen_2", "gpt-4o", 0.25, "v3");
    let sp3 = make_span("gen_3", "claude-4", 0.50, "v2");
    let tid1 = sp1.trace_id;
    db.ingest_spans(vec![sp1, sp2, sp3]).expect("ingest spans");

    let now = now_unix_nanos();
    let sc = EvalScore {
        score_id: "sc_faith_1".into(),
        trace_id: tid1,
        span_id: None,
        name: "faithfulness".into(),
        value_num: Some(0.96),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "grounded".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now,
        version_ns: now,
    };
    db.put_score(sc).expect("put score");

    // 4. Create ClickHouse Dictionary and populate entries.
    db.query(
        "CREATE DICTIONARY model_pricing_dict \
         (model String, tier String DEFAULT 'unknown', max_ctx Int64 DEFAULT 0) \
         PRIMARY KEY model \
         SOURCE(DIRECT()) \
         LIFETIME(MIN 60 MAX 300) \
         LAYOUT(COMPLEX_KEY_HASHED())",
    )
    .expect("create dictionary");
    let mut d_row = BTreeMap::new();
    d_row.insert("model".into(), DictValue::String("gpt-4o".into()));
    d_row.insert("tier".into(), DictValue::String("flagship".into()));
    d_row.insert("max_ctx".into(), DictValue::from_json(&JsonValue::Int(200_000)));
    db.dictionaries()
        .upsert_rows("model_pricing_dict", vec![d_row])
        .expect("upsert dictionary entries");

    // 5. Create disk-backed `.ctseg` Custom Table, flush segments, evolve schema (`ADD`, `RENAME`, `MODIFY`),
    //    and leave 1 extra row in memtable before backup!
    let tbl_schema = CustomTableSchema::new(
        "eval_events",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("label", CustomColType::String),
            CustomColDef::new("score", CustomColType::Int64),
            CustomColDef::new("_version", CustomColType::UInt64),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_version".into()),
            is_deleted_col: None,
        },
        vec!["id".into()],
    );
    db.custom_tables()
        .create_table(tbl_schema, false)
        .expect("create custom table");

    // Insert 4 rows (> memtable_max_rows=3) -> flushes a `.ctseg` segment!
    let mut batch1 = Vec::new();
    for i in 1..=4i64 {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("label".into(), JsonValue::String(format!("row_{i}")));
        r.insert("score".into(), JsonValue::Int(i * 10));
        r.insert("_version".into(), JsonValue::Int(1));
        batch1.push(r);
    }
    db.custom_tables()
        .insert_rows("eval_events", batch1)
        .expect("insert batch1");

    // Evolve schema online (zero rewrite of historical `.ctseg`!):
    let mut region_col = CustomColDef::new("region", CustomColType::String);
    region_col.default_value = Some(JsonValue::String("us-east".into()));
    db.custom_tables()
        .add_column(
            "eval_events",
            region_col,
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .expect("add_column region");
    db.custom_tables()
        .rename_column("eval_events", "region", "aws_region", false, None, true, None)
        .expect("rename_column region -> aws_region");
    db.custom_tables()
        .modify_column(
            "eval_events",
            "score",
            CustomColType::Float64,
            None,
            None,
            false,
            None,
            true,
            None,
        )
        .expect("modify_column score -> Float64");

    // Insert 1 more row (staying in memtable until `backup_to` calls `flush_all()`!).
    let mut r5 = BTreeMap::new();
    r5.insert("id".into(), JsonValue::Int(5));
    r5.insert("label".into(), JsonValue::String("row_5".into()));
    r5.insert("score".into(), JsonValue::Float(99.5));
    r5.insert("aws_region".into(), JsonValue::String("eu-west".into()));
    r5.insert("_version".into(), JsonValue::Int(1));
    db.custom_tables()
        .insert_rows("eval_events", vec![r5])
        .expect("insert row 5");

    // 6. Execute Unified Atomic BACKUP & Verify BLAKE3 Manifest!
    let report = db.backup_to(bkp_dir.path()).expect("backup_to");
    assert!(report.files_copied >= 5, "expected multiple backed up files");
    let verified = verify_backup(bkp_dir.path()).expect("verify_backup");
    assert_eq!(verified.files_copied, report.files_copied);
    let verified2 = TrajectDb::verify_backup(bkp_dir.path()).expect("TrajectDb::verify_backup");
    assert_eq!(verified2.total_bytes, report.total_bytes);

    let manifest_txt =
        fs::read_to_string(bkp_dir.path().join("BACKUP_MANIFEST.json")).expect("read manifest");
    assert!(
        manifest_txt.contains("custom_tables/catalog.json"),
        "manifest must contain custom_tables/catalog.json"
    );
    assert!(
        manifest_txt.contains("custom_tables/eval_events/") && manifest_txt.contains(".ctseg"),
        "manifest must contain disk-backed .ctseg files: {manifest_txt}"
    );
    assert!(
        manifest_txt.contains("mv_catalog.json") && manifest_txt.contains("mv_states/"),
        "manifest must contain mv_catalog.json and mv_states/"
    );
    assert!(
        manifest_txt.contains("dictionaries/"),
        "manifest must contain dictionaries/"
    );
    assert!(
        manifest_txt.contains("builtin_schema_extensions.json"),
        "manifest must contain builtin_schema_extensions.json"
    );

    // 7. Tamper detection: corrupt 1 byte in a backed-up `.ctseg` file -> MUST reject!
    copy_dir_recursive(bkp_dir.path(), tampered_bkp_dir.path());
    let ctseg_dir = tampered_bkp_dir.path().join("custom_tables/eval_events");
    let ctseg_file = fs::read_dir(&ctseg_dir)
        .expect("read ctseg dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("ctseg"))
        .expect("at least one .ctseg file in backup");
    let mut bytes = fs::read(&ctseg_file).expect("read ctseg");
    bytes[0] ^= 0xFF;
    fs::write(&ctseg_file, &bytes).expect("write tampered ctseg");
    assert!(
        verify_backup(tampered_bkp_dir.path()).is_err(),
        "verify_backup MUST reject 1-byte tampered .ctseg"
    );

    // 8. Pre-populate `restore_dir` with stale files representing deleted tables/MVs/dicts.
    fs::create_dir_all(restore_dir.path().join("custom_tables/deleted_old_tbl")).unwrap();
    fs::write(
        restore_dir
            .path()
            .join("custom_tables/deleted_old_tbl/seg_000001.ctseg"),
        b"stale_ctseg_bytes",
    )
    .unwrap();
    fs::create_dir_all(restore_dir.path().join("mv_states")).unwrap();
    fs::write(
        restore_dir.path().join("mv_states/deleted_old_mv.bin"),
        b"stale_mv_bytes",
    )
    .unwrap();
    fs::create_dir_all(restore_dir.path().join("dictionaries")).unwrap();
    fs::write(
        restore_dir.path().join("dictionaries/deleted_old_dict.json"),
        b"stale_dict_bytes",
    )
    .unwrap();

    // Tampered restore MUST fail BEFORE mutating `restore_dir` (stale files still untouched)!
    assert!(restore_backup(tampered_bkp_dir.path(), restore_dir.path()).is_err());
    assert!(
        restore_dir
            .path()
            .join("custom_tables/deleted_old_tbl/seg_000001.ctseg")
            .exists(),
        "failed restore must not touch target_dir"
    );

    // Valid restore succeeds AND cleans ALL stale subdirectories/files!
    TrajectDb::restore_from_backup(bkp_dir.path(), restore_dir.path())
        .expect("restore_from_backup");
    assert!(
        !restore_dir
            .path()
            .join("custom_tables/deleted_old_tbl")
            .exists(),
        "stale deleted custom table dir must be removed on restore"
    );
    assert!(
        !restore_dir
            .path()
            .join("mv_states/deleted_old_mv.bin")
            .exists(),
        "stale deleted MV state file must be removed on restore"
    );
    assert!(
        !restore_dir
            .path()
            .join("dictionaries/deleted_old_dict.json")
            .exists(),
        "stale deleted dictionary file must be removed on restore"
    );

    // 9. Open fresh TrajectDb on `restore_dir` and verify EVERY restored store!
    let restored = TrajectDb::open(DbConfig::new(restore_dir.path())).expect("open restored db");

    // 9a. Spans & Scores (plus SQL projection of renamed `pricing_tier` & `prompt_version`!)
    let q_spans = restored
        .query("SELECT COUNT(*) FROM spans")
        .expect("query restored spans");
    assert_eq!(q_spans.rows[0][0], JsonValue::Int(3));
    let q_ext = restored
        .query("SELECT prompt_version, pricing_tier FROM spans WHERE name = 'gen_1'")
        .expect("query restored span extension cols");
    assert_eq!(q_ext.rows.len(), 1);
    assert_eq!(q_ext.rows[0][0], JsonValue::String("v2".into()));
    assert_eq!(q_ext.rows[0][1], JsonValue::String("enterprise".into()));

    let q_scores = restored
        .query("SELECT value_num FROM scores WHERE name = 'faithfulness'")
        .expect("query restored scores");
    assert_eq!(q_scores.rows.len(), 1);
    assert_eq!(q_scores.rows[0][0], JsonValue::Float(0.96));

    // 9b. Disk-backed `.ctseg` Custom Table with evolved schema (ADD + RENAME + MODIFY)
    let schema = restored
        .custom_tables()
        .describe_table("eval_events")
        .expect("describe restored eval_events");
    let col_names: Vec<&str> = schema.columns.iter().map(|c| c.name.as_str()).collect();
    assert!(col_names.contains(&"aws_region") && !col_names.contains(&"region"));
    let score_col = schema.columns.iter().find(|c| c.name == "score").unwrap();
    assert_eq!(score_col.col_type, CustomColType::Float64);

    let disk_stats = restored
        .custom_tables()
        .table_disk_stats("eval_events")
        .expect("restored disk stats");
    assert!(
        disk_stats.segment_count >= 1,
        "restored custom table must have flushed .ctseg segments on disk"
    );
    assert_eq!(disk_stats.disk_rows, 5, "all 5 rows flushed to .ctseg");

    let rows = restored
        .custom_tables()
        .scan_rows("eval_events", true)
        .expect("scan restored eval_events");
    assert_eq!(rows.len(), 5);
    let r1 = rows
        .iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(1)))
        .unwrap();
    assert_eq!(
        r1.get("aws_region"),
        Some(&JsonValue::String("us-east".into()))
    );
    assert_eq!(r1.get("score"), Some(&JsonValue::Float(10.0)));
    let r5_restored = rows
        .iter()
        .find(|r| r.get("id") == Some(&JsonValue::Int(5)))
        .unwrap();
    assert_eq!(
        r5_restored.get("aws_region"),
        Some(&JsonValue::String("eu-west".into()))
    );
    assert_eq!(r5_restored.get("score"), Some(&JsonValue::Float(99.5)));

    // 9c. Incremental Materialized View
    let mv_rows = restored
        .mv_catalog()
        .query_mv_rows("mv_model_costs")
        .expect("query restored MV");
    assert_eq!(mv_rows.len(), 2, "expected 2 model groups in restored MV");
    let gpt_row = mv_rows
        .iter()
        .find(|r| r.group_keys.get("model") == Some(&JsonValue::String("gpt-4o".into())))
        .expect("gpt-4o group in MV");
    assert_eq!(gpt_row.values.get("span_cnt"), Some(&JsonValue::Int(2)));

    // 9d. Dictionary
    let tier_val = restored
        .dictionaries()
        .dict_get("model_pricing_dict", "tier", &DictKey::single("gpt-4o"))
        .expect("dictGet restored");
    assert_eq!(tier_val, Some(DictValue::String("flagship".into())));

    // 9e. Built-in `spans` & `scores` Extension Columns
    let spans_exts = restored.builtin_table_extensions("spans");
    assert_eq!(spans_exts.len(), 2);
    assert_eq!(spans_exts[0].name, "prompt_version");
    assert_eq!(spans_exts[0].attr_key, "prompt_version");
    assert_eq!(
        spans_exts[0].default_value,
        Some(JsonValue::String("v1".into()))
    );
    assert_eq!(spans_exts[1].name, "pricing_tier");
    assert_eq!(
        spans_exts[1].attr_key, "tier",
        "attr_key must remain stable across RENAME COLUMN + BACKUP/RESTORE"
    );

    let scores_exts = restored.builtin_table_extensions("scores");
    assert_eq!(scores_exts.len(), 1);
    assert_eq!(scores_exts[0].name, "judge_model");
    assert!(scores_exts[0].nullable);
}

// ============================================================================
// Test 2: Built-in Extension Columns Lifecycle, RBAC, Cold Restart & Stateless S3
// ============================================================================

#[test]
fn test_02_builtin_schema_extensions_lifecycle_rbac_restart_and_stateless_s3() {
    let dir = TempDirGuard::new("builtin_ext_local");

    {
        let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");

        // Setup RBAC roles: read-only analyst vs write-capable engineer.
        db.create_role(make_role("ro_analyst", false, false))
            .expect("create ro_analyst");
        db.create_role(make_role("schema_writer", false, true))
            .expect("create schema_writer");

        // 1. RBAC rejection for read-only and unknown roles!
        let c0 = BuiltinColumnExtension::new("prompt_version", CustomColType::String);
        assert!(
            db.alter_builtin_add_column("spans", c0.clone(), false, Some("ro_analyst"))
                .is_err(),
            "read-only role must be denied ALTER TABLE spans ADD COLUMN"
        );
        assert!(
            db.alter_builtin_add_column("spans", c0.clone(), false, Some("ghost_role"))
                .is_err(),
            "unknown role must be denied"
        );

        // 2. Reject core built-in column collision unless `if_not_exists = true`.
        let collide = BuiltinColumnExtension::new("trace_id", CustomColType::String);
        assert!(
            db.alter_builtin_add_column("spans", collide.clone(), false, Some("schema_writer"))
                .is_err(),
            "colliding with core built-in column must error when if_not_exists=false"
        );
        db.alter_builtin_add_column("spans", collide, true, Some("schema_writer"))
            .expect("if_not_exists=true on core col is a clean no-op");
        assert!(db.builtin_table_extensions("spans").is_empty());

        // Reject unsupported table name.
        assert!(
            db.alter_builtin_add_column("unknown_table", c0.clone(), false, None)
                .is_err()
        );

        // 3. ADD COLUMN on `spans`, `scores`, and `annotations` (using writer role).
        let mut pv = BuiltinColumnExtension::new("prompt_version", CustomColType::String);
        pv.default_value = Some(JsonValue::String("v1".into()));
        pv.default_expr = Some("'v1'".into());
        db.alter_builtin_add_column("spans", pv.clone(), false, Some("schema_writer"))
            .expect("add prompt_version");
        // Duplicate without IF NOT EXISTS fails; with IF NOT EXISTS is no-op.
        assert!(
            db.alter_builtin_add_column("spans", pv.clone(), false, Some("schema_writer"))
                .is_err()
        );
        db.alter_builtin_add_column("spans", pv, true, Some("schema_writer"))
            .expect("duplicate IF NOT EXISTS succeeds");

        let mut score_col = BuiltinColumnExtension::new("custom_score", CustomColType::Int64);
        score_col.default_value = Some(JsonValue::Int(0));
        db.alter_builtin_add_column("spans", score_col, false, None)
            .expect("add custom_score");

        let temp_col = BuiltinColumnExtension::new("to_be_dropped", CustomColType::Bool);
        db.alter_builtin_add_column("spans", temp_col, false, None)
            .expect("add to_be_dropped");

        db.alter_builtin_add_column(
            "scores",
            BuiltinColumnExtension::new("rubric_ver", CustomColType::String),
            false,
            None,
        )
        .expect("add scores.rubric_ver");

        db.alter_builtin_add_column(
            "annotations",
            BuiltinColumnExtension::new("reviewer_team", CustomColType::String),
            false,
            None,
        )
        .expect("add annotations.reviewer_team");

        // 4. MODIFY COLUMN: Int64 -> Float64 + updated default.
        db.alter_builtin_modify_column(
            "spans",
            "custom_score",
            CustomColType::Float64,
            Some(JsonValue::Float(1.5)),
            Some("1.5".into()),
            false,
            Some("schema_writer"),
        )
        .expect("modify custom_score");
        assert!(
            db.alter_builtin_modify_column(
                "spans",
                "missing_col",
                CustomColType::Int64,
                None,
                None,
                false,
                None,
            )
            .is_err()
        );
        db.alter_builtin_modify_column(
            "spans",
            "missing_col",
            CustomColType::Int64,
            None,
            None,
            true,
            None,
        )
        .expect("modify IF EXISTS no-op");

        // 5. RENAME COLUMN: keeps `attr_key` intact!
        db.alter_builtin_rename_column(
            "spans",
            "custom_score",
            "eval_score_f64",
            false,
            Some("schema_writer"),
        )
        .expect("rename custom_score -> eval_score_f64");
        assert!(
            db.alter_builtin_rename_column("spans", "eval_score_f64", "model", false, None)
                .is_err(),
            "cannot rename into core built-in column"
        );

        // 6. CLEAR COLUMN: sets `cleared_before_ns = Some(...)`.
        db.alter_builtin_clear_column("spans", "eval_score_f64", false, Some("schema_writer"))
            .expect("clear eval_score_f64");

        // 7. DROP COLUMN: removes `to_be_dropped`; rejects dropping core `trace_id`.
        assert!(db
            .alter_builtin_drop_column("spans", "trace_id", true, None)
            .is_err());
        db.alter_builtin_drop_column("spans", "to_be_dropped", false, Some("schema_writer"))
            .expect("drop to_be_dropped");
        assert!(db
            .alter_builtin_drop_column("spans", "to_be_dropped", false, None)
            .is_err());
        db.alter_builtin_drop_column("spans", "to_be_dropped", true, None)
            .expect("drop IF EXISTS no-op");
    }

    // 8. Cold Restart Verification!
    {
        let reopened = TrajectDb::open(DbConfig::new(dir.path())).expect("reopen db");
        let spans_exts = reopened.builtin_table_extensions("spans");
        assert_eq!(spans_exts.len(), 2);
        assert_eq!(spans_exts[0].name, "prompt_version");
        assert_eq!(spans_exts[0].attr_key, "prompt_version");
        assert_eq!(spans_exts[0].col_type, CustomColType::String);
        assert_eq!(
            spans_exts[0].default_value,
            Some(JsonValue::String("v1".into()))
        );
        assert_eq!(spans_exts[0].default_expr.as_deref(), Some("'v1'"));

        assert_eq!(spans_exts[1].name, "eval_score_f64");
        assert_eq!(
            spans_exts[1].attr_key, "custom_score",
            "attr_key must stay 'custom_score' across RENAME + cold restart"
        );
        assert_eq!(spans_exts[1].col_type, CustomColType::Float64);
        assert_eq!(spans_exts[1].default_value, Some(JsonValue::Float(1.5)));
        assert!(
            spans_exts[1].cleared_before_ns.unwrap_or(0) > 0,
            "cleared_before_ns must persist across restart"
        );

        assert_eq!(reopened.builtin_table_extensions("scores").len(), 1);
        assert_eq!(
            reopened.builtin_table_extensions("scores")[0].name,
            "rubric_ver"
        );
        assert_eq!(reopened.builtin_table_extensions("annotations").len(), 1);
        assert_eq!(
            reopened.builtin_table_extensions("annotations")[0].name,
            "reviewer_team"
        );
    }

    // 9. Stateless S3 Pod Sync (`stateless_state/builtin_schema_extensions.json` + recursive `.ctseg` bundle)!
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let pod1_cache = TempDirGuard::new("s3_pod1");
    let pod2_cache = TempDirGuard::new("s3_pod2");

    let cfg1 = StatelessS3Config::new("v10-s3-schema-sync", pod1_cache.path())
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let pod1 = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg1, None).expect("open pod1");
    pod1.custom_tables().set_memtable_max_rows(2);

    let mut s3_ext = BuiltinColumnExtension::new("deployment_env", CustomColType::String);
    s3_ext.default_value = Some(JsonValue::String("prod".into()));
    pod1.alter_builtin_add_column("spans", s3_ext, false, None)
        .expect("pod1 add spans.deployment_env");
    pod1.alter_builtin_rename_column("spans", "deployment_env", "env_tag", false, None)
        .expect("pod1 rename deployment_env -> env_tag");

    let s3_tbl = CustomTableSchema::new(
        "s3_logs",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("msg", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    pod1.custom_tables()
        .create_table(s3_tbl, false)
        .expect("pod1 create s3_logs");
    let mut rows = Vec::new();
    for i in 1..=3i64 {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("msg".into(), JsonValue::String(format!("s3_msg_{i}")));
        rows.push(r);
    }
    pod1.custom_tables()
        .insert_rows("s3_logs", rows)
        .expect("pod1 insert s3_logs");

    pod1.sync_catalog_to_stateless_s3()
        .expect("pod1 sync_catalog_to_stateless_s3");

    // Verify S3 state object exists directly under `stateless_state/builtin_schema_extensions.json`!
    let ext_obj = store
        .get("v10-s3-schema-sync/stateless_state/builtin_schema_extensions.json")
        .expect("stateless_state/builtin_schema_extensions.json must exist in S3");
    let ext_txt = String::from_utf8(ext_obj).expect("utf8 ext json");
    assert!(ext_txt.contains("env_tag") && ext_txt.contains("deployment_env"));

    // Boot fresh Pod 2 from the SAME S3 bucket and verify extensions + `.ctseg` custom table restored!
    let cfg2 = StatelessS3Config::new("v10-s3-schema-sync", pod2_cache.path())
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let pod2 = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg2, None).expect("open pod2");

    let pod2_exts = pod2.builtin_table_extensions("spans");
    assert_eq!(pod2_exts.len(), 1);
    assert_eq!(pod2_exts[0].name, "env_tag");
    assert_eq!(pod2_exts[0].attr_key, "deployment_env");
    assert_eq!(
        pod2_exts[0].default_value,
        Some(JsonValue::String("prod".into()))
    );

    let pod2_rows = pod2
        .custom_tables()
        .scan_rows("s3_logs", true)
        .expect("pod2 scan s3_logs restored from recursive catalog_bundle");
    assert_eq!(
        pod2_rows.len(),
        3,
        "pod2 must restore all .ctseg custom table rows"
    );
}

// ============================================================================
// Test 3: Coordinator & Multi-Raft Cluster DDL Broadcast + Follower Replay
// ============================================================================

#[test]
fn test_03_coordinator_and_multi_raft_cluster_ddl_broadcast_and_follower_replay() {
    // Part A: `is_cluster_broadcast_ddl` unit checks for ALL schema-evolution statements!
    let must_broadcast = [
        "ALTER TABLE events ADD COLUMN region String DEFAULT 'us-east'",
        "ALTER TABLE events DROP COLUMN region",
        "ALTER TABLE events MODIFY COLUMN score Float64",
        "ALTER TABLE events RENAME COLUMN region TO aws_region",
        "ALTER TABLE events CLEAR COLUMN aws_region",
        "ALTER TABLE events UPDATE aws_region = 'eu-west' WHERE id = 1",
        "ALTER TABLE events DELETE WHERE id = 1",
        "RENAME TABLE events TO events_v2",
        "TRUNCATE TABLE events_v2",
        "TRUNCATE TABLE IF EXISTS events_v2",
        "UPDATE events_v2 SET aws_region = 'ap-south' WHERE id = 2",
        "-- leading comment\nALTER TABLE spans ADD COLUMN prompt_version String DEFAULT 'v1'",
        "/* block */ UPDATE events SET score = 99 WHERE id = 1",
    ];
    for sql in must_broadcast {
        assert!(
            is_cluster_broadcast_ddl(sql),
            "expected is_cluster_broadcast_ddl == true for: {sql}"
        );
    }
    for non_ddl in [
        "SELECT * FROM spans",
        "INSERT INTO events (id) VALUES (1)",
        "DESCRIBE spans",
        "SHOW TABLES",
    ] {
        assert!(
            !is_cluster_broadcast_ddl(non_ddl),
            "expected is_cluster_broadcast_ddl == false for: {non_ddl}"
        );
    }

    // Part B: 2-Shard HTTP Coordinator DDL Broadcast for schema evolution & mutations!
    {
        let dir0 = TempDirGuard::new("coord_ddl_s0");
        let dir1 = TempDirGuard::new("coord_ddl_s1");
        let db0 = TrajectDb::open(DbConfig::new(dir0.path())).expect("open s0");
        let db1 = TrajectDb::open(DbConfig::new(dir1.path())).expect("open s1");
        let srv0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).expect("spawn s0");
        let srv1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).expect("spawn s1");
        let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
        let ring = parse_shard_spec(&spec).expect("parse ring");
        let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
            .expect("spawn coord");
        let coord_addr = coord.addr.to_string();

        let run_coord_sql = |sql: &str| {
            let mut body_map = BTreeMap::new();
            body_map.insert("query".into(), JsonValue::String(sql.to_string()));
            let payload = JsonValue::Object(body_map).to_canonical_string();
            let (st, resp) = http_request(
                &coord_addr,
                "POST",
                "/api/v1/query",
                &[],
                payload.as_bytes(),
            );
            assert_eq!(st, 200, "coordinator SQL failed ({st}) for `{sql}`: {resp}");
            resp
        };

        run_coord_sql(
            "CREATE TABLE cluster_evo (trace_id String, id Int64, note String, _version UInt64) ENGINE = ReplacingMergeTree(_version) ORDER BY (trace_id, id)",
        );

        let insert_body = "INSERT INTO cluster_evo FORMAT JSONEachRow\n\
            {\"trace_id\":\"00000000000000000000000000000001\",\"id\":1,\"note\":\"n1\",\"_version\":1}\n\
            {\"trace_id\":\"00000000000000000000000000000002\",\"id\":2,\"note\":\"n2\",\"_version\":1}\n";
        let (ist, ibody) = http_request(
            &coord_addr,
            "POST",
            "/",
            &[("Content-Type", "text/plain")],
            insert_body.as_bytes(),
        );
        assert_eq!(ist, 200, "insert failed ({ist}): {ibody}");

        // Broadcast ADD COLUMN -> RENAME COLUMN -> ALTER TABLE UPDATE -> UPDATE SET -> RENAME TABLE -> TRUNCATE TABLE!
        run_coord_sql("ALTER TABLE cluster_evo ADD COLUMN region String DEFAULT 'us-east'");
        for db in [&db0, &db1] {
            let sc = db.custom_tables().describe_table("cluster_evo").unwrap();
            assert!(sc.columns.iter().any(|c| c.name == "region"));
        }

        run_coord_sql("ALTER TABLE cluster_evo RENAME COLUMN region TO aws_region");
        for db in [&db0, &db1] {
            let sc = db.custom_tables().describe_table("cluster_evo").unwrap();
            assert!(sc.columns.iter().any(|c| c.name == "aws_region"));
            assert!(!sc.columns.iter().any(|c| c.name == "region"));
        }

        run_coord_sql("ALTER TABLE cluster_evo UPDATE aws_region = 'eu-west' WHERE id = 1");
        run_coord_sql("UPDATE cluster_evo SET aws_region = 'ap-south' WHERE id = 2");

        let q_after_update =
            run_coord_sql("SELECT id, aws_region FROM cluster_evo ORDER BY id ASC");
        assert!(
            q_after_update.contains("eu-west") && q_after_update.contains("ap-south"),
            "expected updated values across shards, got: {q_after_update}"
        );

        run_coord_sql("RENAME TABLE cluster_evo TO cluster_evo_v2");
        for db in [&db0, &db1] {
            assert!(db.custom_tables().describe_table("cluster_evo").is_err());
            assert!(db.custom_tables().describe_table("cluster_evo_v2").is_ok());
        }

        run_coord_sql("TRUNCATE TABLE cluster_evo_v2");
        for db in [&db0, &db1] {
            assert_eq!(
                db.custom_tables()
                    .scan_rows("cluster_evo_v2", true)
                    .unwrap()
                    .len(),
                0
            );
        }

        coord.stop();
        srv0.stop();
        srv1.stop();
    }

    // Part C: 3-Node Multi-Raft Cluster + Coordinator Broadcast & Offline Follower Replay!
    {
        let d1 = TempDirGuard::new("mr_ddl_n1");
        let d2 = TempDirGuard::new("mr_ddl_n2");
        let d3 = TempDirGuard::new("mr_ddl_n3");

        // Reserve 3 disjoint ports below the OS ephemeral range. Keep `l1`/`l2` bound until their
        // nodes start, and drop `l3` before adding shards so peers targeting offline `n3` fail fast
        // with connection refused rather than waiting on an unaccepted backlog.
        let mut reserved = crate::ports::reserve_bound_ports(3);
        let (p3, l3) = reserved.pop().unwrap();
        let (p2, l2) = reserved.pop().unwrap();
        let (p1, l1) = reserved.pop().unwrap();
        let a1 = format!("127.0.0.1:{p1}");
        let a2 = format!("127.0.0.1:{p2}");
        let a3 = format!("127.0.0.1:{p3}");

        let db1 = Arc::new(TrajectDb::open(DbConfig::new(d1.path().join("db"))).unwrap());
        let db2 = Arc::new(TrajectDb::open(DbConfig::new(d2.path().join("db"))).unwrap());
        let db3 = Arc::new(TrajectDb::open(DbConfig::new(d3.path().join("db"))).unwrap());

        let srv1 = spawn_server((*db1).clone(), "127.0.0.1:0", 2).unwrap();
        let srv2 = spawn_server((*db2).clone(), "127.0.0.1:0", 2).unwrap();
        let srv3 = spawn_server((*db3).clone(), "127.0.0.1:0", 2).unwrap();

        let mut c1 = MultiRaftNodeConfig::new(1, &a1, d1.path().join("raft"));
        c1.heartbeat_ms = 40;
        c1.election_timeout_ms = 200;
        let mut c2 = MultiRaftNodeConfig::new(2, &a2, d2.path().join("raft"));
        c2.heartbeat_ms = 40;
        c2.election_timeout_ms = 200;

        drop(l1);
        let n1 = MultiRaftClusterNode::spawn(c1).unwrap();
        drop(l2);
        let n2 = MultiRaftClusterNode::spawn(c2).unwrap();
        drop(l3);

        // Start only n1 & n2 (quorum 2/3) while n3 is offline so n3 MUST replay all DDLs on join!
        n1.add_shard(
            0,
            HashMap::from([(2, a2.clone()), (3, a3.clone())]),
            Arc::clone(&db1),
            None,
        )
        .unwrap();
        n2.add_shard(
            0,
            HashMap::from([(1, a1.clone()), (3, a3.clone())]),
            Arc::clone(&db2),
            None,
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let l1 = n1
                .shard_status(0)
                .map(|s| s.leader_id == Some(1))
                .unwrap_or(false);
            let l2 = n2
                .shard_status(0)
                .map(|s| s.leader_id == Some(2))
                .unwrap_or(false);
            if l1 || l2 {
                break;
            }
            assert!(Instant::now() < deadline, "no Multi-Raft leader elected");
            std::thread::sleep(Duration::from_millis(25));
        }

        let replicas = vec![
            ShardReplicaEndpoint::new(1, 0, format!("http://{}", srv1.addr), a1.clone()),
            ShardReplicaEndpoint::new(2, 0, format!("http://{}", srv2.addr), a2.clone()),
            ShardReplicaEndpoint::new(3, 0, format!("http://{}", srv3.addr), a3.clone()),
        ];
        let mut rep_map = HashMap::new();
        rep_map.insert(0u32, replicas);
        let router = Arc::new(ShardLeaderRouter::with_replicas(rep_map, None, "localhost"));

        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(
            0,
            vec![
                format!("http://{}", srv1.addr),
                format!("http://{}", srv2.addr),
                format!("http://{}", srv3.addr),
            ],
        );
        let coord_cfg =
            CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router));
        let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn mr coord");
        let coord_addr = coord.addr.to_string();

        let run_mr_ddl = |sql: &str| {
            let mut m = BTreeMap::new();
            m.insert("query".into(), JsonValue::String(sql.to_string()));
            let body = JsonValue::Object(m).to_canonical_string();
            let (st, resp) =
                http_request(&coord_addr, "POST", "/api/v1/query", &[], body.as_bytes());
            assert_eq!(st, 200, "Multi-Raft DDL failed ({st}) for `{sql}`: {resp}");
        };

        // 1. Replicate CREATE TABLE + ADD COLUMN + RENAME COLUMN through Coordinator -> Multi-Raft ExecuteDdl!
        run_mr_ddl(
            "CREATE TABLE mr_evo (id Int64, label String, _version UInt64) ENGINE = ReplacingMergeTree(_version) ORDER BY id",
        );
        run_mr_ddl("ALTER TABLE mr_evo ADD COLUMN region String DEFAULT 'us-east'");
        run_mr_ddl("ALTER TABLE mr_evo RENAME COLUMN region TO aws_region");

        // 2. Replicate rows via Multi-Raft custom rows quorum!
        router
            .propose_custom_rows_quorum(
                0,
                "mr_evo".into(),
                r#"[{"id":1,"label":"alpha","_version":1},{"id":2,"label":"beta","_version":1}]"#
                    .into(),
                None,
                Duration::from_secs(10),
            )
            .expect("propose custom rows");

        // 3. Replicate ALTER TABLE UPDATE + RENAME TABLE through Coordinator -> Multi-Raft!
        run_mr_ddl("ALTER TABLE mr_evo UPDATE aws_region = 'eu-west' WHERE id = 1");
        run_mr_ddl("RENAME TABLE mr_evo TO mr_evo_v2");

        // Verify both online nodes (`db1`, `db2`) have `mr_evo_v2` with updated row id=1 -> `eu-west`!
        let check_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ok1 = db1
                .custom_tables()
                .scan_rows("mr_evo_v2", true)
                .map(|rows| {
                    rows.len() == 2
                        && rows.iter().any(|r| {
                            r.get("id") == Some(&JsonValue::Int(1))
                                && r.get("aws_region")
                                    == Some(&JsonValue::String("eu-west".into()))
                        })
                })
                .unwrap_or(false);
            let ok2 = db2
                .custom_tables()
                .scan_rows("mr_evo_v2", true)
                .map(|rows| {
                    rows.len() == 2
                        && rows.iter().any(|r| {
                            r.get("id") == Some(&JsonValue::Int(1))
                                && r.get("aws_region")
                                    == Some(&JsonValue::String("eu-west".into()))
                        })
                })
                .unwrap_or(false);
            if ok1 && ok2 {
                break;
            }
            assert!(
                Instant::now() < check_deadline,
                "db1 & db2 did not converge on mr_evo_v2 update"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        // Now TRUNCATE TABLE via Multi-Raft!
        run_mr_ddl("TRUNCATE TABLE mr_evo_v2");

        // 4. Bring offline follower `n3` online and verify full Multi-Raft ExecuteDdl follower replay!
        let mut c3 = MultiRaftNodeConfig::new(3, &a3, d3.path().join("raft"));
        c3.heartbeat_ms = 40;
        c3.election_timeout_ms = 200;
        let n3 = MultiRaftClusterNode::spawn(c3).unwrap();
        n3.add_shard(
            0,
            HashMap::from([(1, a1.clone()), (2, a2.clone())]),
            Arc::clone(&db3),
            None,
        )
        .unwrap();

        let replay_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let n3_has_v2 = db3
                .custom_tables()
                .describe_table("mr_evo_v2")
                .map(|s| s.columns.iter().any(|c| c.name == "aws_region"))
                .unwrap_or(false);
            let n3_empty = db3
                .custom_tables()
                .scan_rows("mr_evo_v2", true)
                .map(|r| r.is_empty())
                .unwrap_or(false);
            let st1 = n1.shard_status(0).unwrap();
            let st3 = n3.shard_status(0).unwrap();
            if n3_has_v2 && n3_empty && st3.last_applied >= st1.commit_index {
                break;
            }
            assert!(
                Instant::now() < replay_deadline,
                "follower n3 failed to replay ExecuteDdl log (has_v2={n3_has_v2}, empty={n3_empty}, st3={st3:?}, st1={st1:?})"
            );
            std::thread::sleep(Duration::from_millis(30));
        }

        // 5. Verify idempotent re-application: re-proposing `ALTER TABLE mr_evo_v2 ADD COLUMN aws_region String`
        //    (already exists) must NOT wedge Multi-Raft apply index!
        router
            .propose_ddl_quorum(
                0,
                "ALTER TABLE mr_evo_v2 ADD COLUMN aws_region String".into(),
                None,
                Duration::from_secs(10),
            )
            .expect("idempotent duplicate ADD COLUMN replay must not wedge Raft");

        // 6. P0 #1 Regression: Duplicate `CREATE DATABASE` AND a deterministic failing DDL
        //    (`DROP DATABASE default`) MUST NEVER wedge the Multi-Raft shard!
        router
            .propose_ddl_quorum(
                0,
                "CREATE DATABASE mr_audit_db".into(),
                None,
                Duration::from_secs(10),
            )
            .expect("initial CREATE DATABASE mr_audit_db");
        router
            .propose_ddl_quorum(
                0,
                "CREATE DATABASE mr_audit_db".into(),
                None,
                Duration::from_secs(10),
            )
            .expect("duplicate CREATE DATABASE mr_audit_db must not wedge Raft");

        let bad_ddl_res = router.propose_ddl_quorum(
            0,
            "DROP DATABASE default".into(),
            None,
            Duration::from_secs(10),
        );
        assert!(
            bad_ddl_res.is_err(),
            "DROP DATABASE default must return error to proposer"
        );

        // Immediately propose a subsequent valid DDL to prove applied_index advanced cleanly!
        router
            .propose_ddl_quorum(
                0,
                "CREATE TABLE mr_post_err_ok (id Int64) ENGINE = MergeTree() ORDER BY id".into(),
                None,
                Duration::from_secs(10),
            )
            .expect("shard must remain healthy and unwedged after failed DDL");
        let post_err_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ok1 = db1.custom_tables().describe_table("mr_post_err_ok").is_ok();
            let ok2 = db2.custom_tables().describe_table("mr_post_err_ok").is_ok();
            let ok3 = db3.custom_tables().describe_table("mr_post_err_ok").is_ok();
            if ok1 && ok2 && ok3 {
                break;
            }
            assert!(
                Instant::now() < post_err_deadline,
                "post-error DDL must be applied cleanly across all 3 replicas (db1={ok1}, db2={ok2}, db3={ok3})"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        // Non-default DDL and bare JSONEachRow inserts must retain their database
        // through the coordinator's replicated HTTP path on every replica.
        let (status, body) = http_request(
            &coord_addr,
            "POST",
            "/api/v1/query?database=mr_audit_db",
            &[],
            br#"{"query":"CREATE TABLE mr_scoped (id Int64) ENGINE = MergeTree ORDER BY id"}"#,
        );
        assert_eq!(status, 200, "scoped DDL: {body}");
        let headers = [("X-ClickHouse-Database", "mr_audit_db"), ("Content-Type", "text/plain")];
        let (status, body) = http_request(
            &coord_addr, "POST", "/", &headers,
            b"INSERT INTO mr_scoped FORMAT JSONEachRow\n{\"id\":7}\n",
        );
        assert_eq!(status, 200, "scoped insert: {body}");
        let (status, body) = http_request(
            &coord_addr, "POST", "/", &headers,
            b"INSERT INTO mr_post_err_ok FORMAT JSONEachRow\n{\"id\":8}\n",
        );
        assert_eq!(status, 400, "wrong database: {body}");
        let (status, body) = http_request(
            &coord_addr, "POST", "/?database=default", &[("Content-Type", "text/plain")],
            b"INSERT INTO mr_post_err_ok FORMAT JSONEachRow\n{\"id\":9}\n",
        );
        assert_eq!(status, 200, "default insert: {body}");
        let deadline = Instant::now() + Duration::from_secs(5);
        for db in [&db1, &db2, &db3] {
            while db.custom_tables().scan_rows("mr_post_err_ok", false).unwrap().is_empty() {
                assert!(Instant::now() < deadline, "replica did not apply default insert");
                std::thread::sleep(Duration::from_millis(25));
            }
            assert_eq!(db.query("SELECT id FROM mr_audit_db.mr_scoped").unwrap().rows,
                vec![vec![JsonValue::Int(7)]]);
            assert_eq!(db.query("SELECT id FROM default.mr_post_err_ok").unwrap().rows,
                vec![vec![JsonValue::Int(9)]]);
        }

        coord.stop();
        n3.stop();
        n2.stop();
        n1.stop();
        srv3.stop();
        srv2.stop();
        srv1.stop();
    }
}
