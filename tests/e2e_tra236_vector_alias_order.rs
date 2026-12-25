//! A raw row cannot supply a computed SELECT alias for early LIMIT truncation.
use std::fs;
use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn make(id: u64, near: bool) -> Span {
    Span {
        trace_id: TraceId([1; 16]),
        span_id: SpanId(id.to_be_bytes()),
        name: if near { "near" } else { "far" }.into(),
        start_ns: 1_790_000_000_000_000_000 + if near { 501 } else { id },
        end_ns: 1_790_000_000_000_003_000,
        output_text: if near { "ultrarare" } else { "ordinary" }.into(),
        embedding: Some(if near {
            vec![1., 0., 0., 0.]
        } else {
            vec![0., 1., 0., 0.]
        }),
        ..Default::default()
    }
}

#[test]
fn computed_sort_keys_survive_limit_and_ties() {
    let path = std::env::temp_dir().join(format!("tra236_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let mut spans: Vec<_> = (1..=1000).map(|id| make(id, false)).collect();
    spans.insert(500, make(0xffff_ffff_ffff_00aa, true));
    db.ingest_spans(spans).unwrap();
    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        for (source, order, limit, n) in [
            ("spans", "d", "5", 5),
            ("spans AS s", "d", "5", 5),
            ("spans AS s", "d", "1 OFFSET 0", 1),
            ("spans", "d, span_id", "5", 5),
            ("spans AS s", "d", "2000", 1001),
        ] {
            let sql = format!(
                "SELECT span_id, name, COSINE_DISTANCE(embedding, [1,0,0,0]) AS d FROM {source} ORDER BY {order} ASC LIMIT {limit}"
            );
            let rows = db.query(&sql).unwrap().rows;
            assert_eq!(rows.len(), n, "{phase} {sql}");
            assert_eq!(
                rows[0][0].as_str(),
                Some("ffffffffffff00aa"),
                "{phase} {sql}"
            );
            assert_eq!(rows[0][2].as_f64(), Some(0.0));
            for (i, row) in rows.iter().enumerate().skip(1) {
                assert_eq!(row[2].as_f64(), Some(1.0));
                if order.contains("span_id") {
                    assert_eq!(row[0].as_str(), Some(format!("{i:016x}").as_str()));
                }
            }
        }
        let sql = "SELECT name, BM25_SCORE('ultrarare') AS score FROM spans ORDER BY score DESC, span_id ASC LIMIT 5";
        assert_eq!(
            db.query(sql).unwrap().rows[0][0].as_str(),
            Some("near"),
            "{phase}"
        );
    }
    drop(db);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn lightweight_rows_respect_computed_alias_and_shadowed_column() {
    let path = std::env::temp_dir().join(format!("tra236_fast_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    for offset in [0, 50] {
        db.ingest_spans((1..=50).map(|id| make(id + offset, false)).collect())
            .unwrap();
        db.flush().unwrap();
        for alias in ["sorted", "start_ns"] {
            let sql = format!(
                "SELECT span_id, duration_ns AS {alias} FROM spans ORDER BY {alias} ASC LIMIT 1"
            );
            let rows = db.query(&sql).unwrap().rows;
            assert_eq!(
                rows[0][0].as_str(),
                Some(format!("{:016x}", offset + 50).as_str()),
                "{sql}"
            );
        }
    }
    drop(db);
    fs::remove_dir_all(path).unwrap();
}

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        Self(std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex())))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_uncached(path: &std::path::Path, max_mem: Option<usize>) -> TrajectDb {
    let mut cfg = DbConfig::new(path);
    cfg.enable_query_cache = false;
    if let Some(bytes) = max_mem {
        cfg.max_query_memory_bytes = bytes;
    }
    TrajectDb::open(cfg).unwrap()
}

fn make_attr_span(id: u64) -> Span {
    Span {
        trace_id: TraceId([1; 16]),
        span_id: SpanId(id.to_be_bytes()),
        name: format!("span_{id}"),
        start_ns: 1_790_000_000_000_000_000 + id,
        end_ns: 1_790_000_000_000_003_000 + id,
        ..Default::default()
    }
}

fn hex_ids(ids: impl IntoIterator<Item = u64>) -> Vec<String> {
    ids.into_iter().map(|id| format!("{id:016x}")).collect()
}

#[test]
fn dotted_attribute_top_n() {
    let dir = TempDirGuard::new("span_path_top_n_dotted");
    let db = open_uncached(&dir.0, None);
    let spans: Vec<_> = (1..=1000u64)
        .map(|i| {
            let mut sp = make_attr_span(i);
            sp.attributes
                .insert("priority".into(), JsonValue::Int(i as i64));
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();

    let desc_want_ids = hex_ids((991..=1000u64).rev());
    let desc_want_vals: Vec<i64> = (991..=1000i64).rev().collect();
    let asc_want_ids = hex_ids(1..=10u64);
    let asc_want_vals: Vec<i64> = (1..=10i64).collect();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        for sql in [
            "SELECT span_id, attributes.priority FROM spans ORDER BY attributes.priority DESC LIMIT 10",
            "SELECT s.span_id, s.attributes.priority FROM spans s ORDER BY s.attributes.priority DESC LIMIT 10",
            "SELECT spans.span_id, spans.attributes.priority FROM spans ORDER BY spans.attributes.priority DESC LIMIT 10",
            "SELECT span_id, attributes.priority AS priority FROM spans ORDER BY priority DESC LIMIT 10",
            "SELECT span_id, attributes.priority FROM spans ORDER BY priority DESC LIMIT 10",
            "SELECT span_id, attributes->'priority' FROM spans ORDER BY attributes->'priority' DESC LIMIT 10",
        ] {
            let rows = db.query(sql).unwrap().rows;
            let got_ids: Vec<String> = rows
                .iter()
                .map(|r| r[0].as_str().unwrap_or("").to_string())
                .collect();
            let got_vals: Vec<i64> = rows.iter().map(|r| r[1].as_i64().unwrap_or(-1)).collect();
            assert_eq!(got_ids, desc_want_ids, "{phase} ids mismatch: {sql}");
            assert_eq!(got_vals, desc_want_vals, "{phase} vals mismatch: {sql}");
        }
        for sql in [
            "SELECT span_id, attributes.priority FROM spans ORDER BY attributes.priority ASC LIMIT 10",
            "SELECT s.span_id, s.attributes.priority FROM spans s ORDER BY s.attributes.priority ASC LIMIT 10",
            "SELECT span_id, attributes.priority FROM spans ORDER BY priority ASC LIMIT 10",
        ] {
            let rows = db.query(sql).unwrap().rows;
            let got_ids: Vec<String> = rows
                .iter()
                .map(|r| r[0].as_str().unwrap_or("").to_string())
                .collect();
            let got_vals: Vec<i64> = rows.iter().map(|r| r[1].as_i64().unwrap_or(-1)).collect();
            assert_eq!(got_ids, asc_want_ids, "{phase} asc ids mismatch: {sql}");
            assert_eq!(got_vals, asc_want_vals, "{phase} asc vals mismatch: {sql}");
        }
    }
}

#[test]
fn named_like_core_column() {
    for raw_ids in [false, true] {
        for phase in ["memtable", "flushed_10_segs"] {
            let dir = TempDirGuard::new(&format!("span_path_core_name_{raw_ids}_{phase}"));
            let db = open_uncached(&dir.0, None);
            for chunk in (1..=1000u64).collect::<Vec<_>>().chunks(100) {
                let batch: Vec<_> = chunk
                    .iter()
                    .map(|&i| {
                        let mut sp = make_attr_span(i);
                        sp.cost_usd = i as f64;
                        sp.attributes
                            .insert("cost".into(), JsonValue::Int((1000 - i) as i64));
                        if raw_ids {
                            sp.set_raw_ids(None, Some(&format!("step-{i}")), None);
                        }
                        sp
                    })
                    .collect();
                db.ingest_spans(batch).unwrap();
                if phase == "flushed_10_segs" {
                    db.flush().unwrap();
                }
            }

            let want_ids: Vec<String> = if raw_ids {
                vec!["step-1".into(), "step-2".into(), "step-3".into()]
            } else {
                hex_ids(1..=3u64)
            };
            let want_vals = vec![999i64, 998, 997];
            for sql in [
                "SELECT span_id, attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 3",
                "SELECT s.span_id, s.attributes.cost FROM spans s ORDER BY s.attributes.cost DESC LIMIT 3",
                "SELECT span_id, attributes.cost FROM spans ORDER BY cost DESC LIMIT 3",
                "SELECT span_id, attributes.cost AS cost FROM spans ORDER BY cost DESC LIMIT 3",
            ] {
                let rows = db.query(sql).unwrap().rows;
                let got_ids: Vec<String> = rows
                    .iter()
                    .map(|r| r[0].as_str().unwrap_or("").to_string())
                    .collect();
                let got_vals: Vec<i64> = rows.iter().map(|r| r[1].as_i64().unwrap_or(-1)).collect();
                assert_eq!(
                    got_ids, want_ids,
                    "raw_ids={raw_ids} {phase} ids mismatch: {sql}"
                );
                assert_eq!(
                    got_vals, want_vals,
                    "raw_ids={raw_ids} {phase} vals mismatch: {sql}"
                );
            }
        }
    }
}

#[test]
fn projection_precedence() {
    let dir = TempDirGuard::new("span_path_proj_prec");
    let db = open_uncached(&dir.0, None);
    let spans: Vec<_> = (1..=1000u64)
        .map(|i| {
            let mut sp = make_attr_span(i);
            sp.cost_usd = i as f64;
            sp.attributes
                .insert("cost_usd".into(), JsonValue::Int((1000 - i) as i64));
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        // Wildcard fills `cost_usd` first; unaliased `attributes.cost_usd` does not overwrite it,
        // so `ORDER BY cost_usd DESC` orders by the core `cost_usd` column (1000, 999, 998).
        let sql_unaliased = "SELECT *, attributes.cost_usd FROM spans ORDER BY cost_usd DESC LIMIT 3";
        let res = db.query(sql_unaliased).unwrap();
        let sid_idx = res
            .columns
            .iter()
            .position(|c| c == "span_id")
            .expect("span_id column");
        let got_ids: Vec<String> = res
            .rows
            .iter()
            .map(|r| r[sid_idx].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            got_ids,
            hex_ids([1000, 999, 998]),
            "{phase} unaliased wildcard precedence"
        );

        // An explicit alias overwrites the wildcard slot, so `ORDER BY cost_usd DESC` orders by
        // `attributes.cost_usd` (1, 2, 3).
        let sql_aliased =
            "SELECT *, attributes.cost_usd AS cost_usd FROM spans ORDER BY cost_usd DESC LIMIT 3";
        let res_aliased = db.query(sql_aliased).unwrap();
        let sid_idx2 = res_aliased
            .columns
            .iter()
            .position(|c| c == "span_id")
            .expect("span_id column");
        let got_ids2: Vec<String> = res_aliased
            .rows
            .iter()
            .map(|r| r[sid_idx2].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            got_ids2,
            hex_ids([1, 2, 3]),
            "{phase} explicit alias overwrites wildcard precedence"
        );
    }
}

#[test]
fn json_text_column() {
    let dir = TempDirGuard::new("span_path_json_text");
    let db = open_uncached(&dir.0, None);
    let spans: Vec<_> = (1..=1000u64)
        .map(|i| {
            let mut sp = make_attr_span(i);
            sp.cost_usd = i as f64;
            sp.status_message = format!(r#"{{"cost":{}}}"#, 1000 - i);
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        for sql in [
            "SELECT span_id, status_message.cost FROM spans ORDER BY status_message.cost DESC LIMIT 3",
            "SELECT s.span_id, s.status_message.cost FROM spans s ORDER BY s.status_message.cost DESC LIMIT 3",
            "SELECT span_id, status_message.cost FROM spans ORDER BY cost DESC LIMIT 3",
        ] {
            let rows = db.query(sql).unwrap().rows;
            let got_ids: Vec<String> = rows
                .iter()
                .map(|r| r[0].as_str().unwrap_or("").to_string())
                .collect();
            let got_vals: Vec<i64> = rows.iter().map(|r| r[1].as_i64().unwrap_or(-1)).collect();
            assert_eq!(got_ids, hex_ids([1, 2, 3]), "{phase} ids mismatch: {sql}");
            assert_eq!(got_vals, vec![999, 998, 997], "{phase} vals mismatch: {sql}");
        }
    }
}

#[test]
fn nulls_times_long_text() {
    let dir = TempDirGuard::new("span_path_nulls_times_long");
    let db = open_uncached(&dir.0, None);
    let pad = "a".repeat(4096);
    let spans: Vec<_> = (1..=200u64)
        .map(|i| {
            let mut sp = make_attr_span(i);
            // 1..=20 have NULL `rank` (missing), 21..=200 have buckets with ties.
            if i > 20 {
                sp.attributes
                    .insert("rank".into(), JsonValue::Int(((i - 1) / 5) as i64));
            }
            sp.attributes
                .insert("tie".into(), JsonValue::Int((300 - i) as i64));

            // Mixed `created_at` formats where chronological order differs from lexicographic order:
            // - span 200: "2026-06-01T02:00:00-04:00" (= 06:00:00Z, latest instant)
            // - span 199: "2026-06-01 05:00:00" (space < 'T' lexicographically, 05:00:00Z)
            // - span 198: "2026-06-01T04:00:00Z" (04:00:00Z)
            // - span 197: "2026-06-01T06:30:00+03:00" (= 03:30:00Z, earlier than 04:00Z despite "06:30" > "04:00")
            let ts = match i {
                200 => "2026-06-01T02:00:00-04:00".to_string(),
                199 => "2026-06-01 05:00:00".to_string(),
                198 => "2026-06-01T04:00:00Z".to_string(),
                197 => "2026-06-01T06:30:00+03:00".to_string(),
                _ => format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60),
            };
            sp.attributes
                .insert("created_at".into(), JsonValue::String(ts));

            // 4 KB attribute strings (> ATTR_INTERN_MIN_BYTES = 2048 -> FastCDC-interned on flush).
            sp.attributes.insert(
                "long_note".into(),
                JsonValue::String(format!("{i:04}_{pad}")),
            );
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }

        // NULLS FIRST with secondary tie-breaker (`tie ASC` -> id 20 has tie 280, 19->281, ..., 16->284).
        let nf = db
            .query(
                "SELECT span_id, attributes.rank, attributes.tie FROM spans \
                 ORDER BY attributes.rank DESC NULLS FIRST, attributes.tie ASC LIMIT 5",
            )
            .unwrap()
            .rows;
        let nf_ids: Vec<String> = nf
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(nf_ids, hex_ids([20, 19, 18, 17, 16]), "{phase} NULLS FIRST");

        // NULLS LAST with secondary tie-breaker: highest rank = (200-1)/5 = 39 for ids 196..=200;
        // `tie = 300 - i`, so `tie ASC` orders them 200, 199, 198, 197, 196.
        let nl = db
            .query(
                "SELECT span_id, attributes.rank, attributes.tie FROM spans \
                 ORDER BY attributes.rank DESC NULLS LAST, attributes.tie ASC LIMIT 5",
            )
            .unwrap()
            .rows;
        let nl_ids: Vec<String> = nl
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            nl_ids,
            hex_ids([200, 199, 198, 197, 196]),
            "{phase} NULLS LAST + secondary key"
        );

        // Mixed `created_at` formats must compare temporally, not lexicographically.
        let ts_rows = db
            .query(
                "SELECT span_id, attributes.created_at FROM spans \
                 ORDER BY attributes.created_at DESC LIMIT 4",
            )
            .unwrap()
            .rows;
        let ts_ids: Vec<String> = ts_rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            ts_ids,
            hex_ids([200, 199, 198, 197]),
            "{phase} mixed created_at temporal order"
        );

        // 4 KB FastCDC-interned strings ordered through same-name alias and unaliased short name.
        for sql in [
            "SELECT span_id, attributes.long_note AS long_note FROM spans ORDER BY long_note DESC LIMIT 5",
            "SELECT span_id, attributes.long_note FROM spans ORDER BY long_note DESC LIMIT 5",
        ] {
            let rows = db.query(sql).unwrap().rows;
            let got_ids: Vec<String> = rows
                .iter()
                .map(|r| r[0].as_str().unwrap_or("").to_string())
                .collect();
            assert_eq!(
                got_ids,
                hex_ids([200, 199, 198, 197, 196]),
                "{phase} 4 KB string through alias: {sql}"
            );
        }
    }
}

#[test]
fn stays_bounded() {
    // Part A: 20,000 spans with a 4 MiB query memory budget.
    {
        let dir = TempDirGuard::new("span_path_bounded_20k");
        let db = open_uncached(&dir.0, Some(4 * 1024 * 1024));
        for chunk in (1..=20_000u64).collect::<Vec<_>>().chunks(2_000) {
            let batch: Vec<_> = chunk
                .iter()
                .map(|&i| {
                    let mut sp = make_attr_span(i);
                    sp.attributes
                        .insert("priority".into(), JsonValue::Int(i as i64));
                    sp
                })
                .collect();
            db.ingest_spans(batch).unwrap();
        }
        let want_ids = hex_ids((19_991..=20_000u64).rev());
        for phase in ["memtable", "flushed"] {
            if phase == "flushed" {
                db.flush().unwrap();
            }
            let rows = db
                .query(
                    "SELECT span_id, attributes.priority FROM spans \
                     ORDER BY attributes.priority DESC LIMIT 10",
                )
                .unwrap_or_else(|e| panic!("{phase} 20k bounded scan failed: {e}"))
                .rows;
            let got_ids: Vec<String> = rows
                .iter()
                .map(|r| r[0].as_str().unwrap_or("").to_string())
                .collect();
            assert_eq!(got_ids, want_ids, "{phase} 20k top-10 mismatch");
        }
    }

    // Part B: 100 spans x 100 KB outputs (10 MiB total, Merkle-offloaded), alias form, LIMIT 20,
    // 5 MiB budget. Post-hydrating only the 20 winners stays near ~4.1 MiB (2 MiB post-hydrate +
    // 2 MiB projection), whereas hydrating during scan (2*LIMIT = 40 spans -> >6 MiB) or falling
    // back to a full sort (100 spans -> >10 MiB) exceeds the 5 MiB budget.
    {
        let dir = TempDirGuard::new("span_path_bounded_100k_out");
        let db = open_uncached(&dir.0, Some(5 * 1024 * 1024));
        let big_out = "z".repeat(100 * 1024);
        let spans: Vec<_> = (1..=100u64)
            .map(|i| {
                let mut sp = make_attr_span(i);
                sp.output_text = format!("{i:04}_{big_out}");
                sp.attributes
                    .insert("priority".into(), JsonValue::Int(i as i64));
                sp
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        let want_ids = hex_ids((81..=100u64).rev());
        for phase in ["memtable", "flushed"] {
            if phase == "flushed" {
                db.flush().unwrap();
            }
            for sql in [
                "SELECT span_id, output_text, attributes.priority AS priority FROM spans ORDER BY priority DESC LIMIT 20",
                "SELECT span_id, output_text, attributes.priority FROM spans ORDER BY priority DESC LIMIT 20",
            ] {
                let rows = db
                    .query(sql)
                    .unwrap_or_else(|e| panic!("{phase} 100KB bounded scan failed ({sql}): {e}"))
                    .rows;
                let got_ids: Vec<String> = rows
                    .iter()
                    .map(|r| r[0].as_str().unwrap_or("").to_string())
                    .collect();
                assert_eq!(got_ids, want_ids, "{phase} 100KB top-20 mismatch: {sql}");
                assert!(
                    rows[0][1].as_str().is_some_and(|s| s.starts_with("0100_")),
                    "{phase} winning output_text must be hydrated"
                );
            }
        }
    }
}

#[test]
fn policy_caller() {
    for phase in ["memtable", "flushed_10_segs"] {
        let dir = TempDirGuard::new(&format!("span_path_policy_{phase}"));
        let db = open_uncached(&dir.0, None);
        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'k_owner'")
            .unwrap();
        db.query_as_role(
            "CREATE ROLE proj_reader API_KEY 'k_reader'",
            Some("owner_su"),
        )
        .unwrap();
        db.query_as_role("GRANT SELECT ON * TO proj_reader", Some("owner_su"))
            .unwrap();
        db.query_as_role(
            "CREATE POLICY proj_a_only ON spans FOR proj_reader USING (project_id = 'proj_a')",
            Some("owner_su"),
        )
        .unwrap();

        for chunk in (1..=1000u64).collect::<Vec<_>>().chunks(100) {
            let batch: Vec<_> = chunk
                .iter()
                .map(|&i| {
                    let mut sp = make_attr_span(i);
                    sp.cost_usd = i as f64;
                    sp.attributes
                        .insert("cost".into(), JsonValue::Int((1000 - i) as i64));
                    sp.attributes.insert(
                        "project_id".into(),
                        JsonValue::String(if i % 2 == 1 { "proj_a" } else { "proj_b" }.into()),
                    );
                    sp.set_raw_ids(None, Some(&format!("step-{i}")), None);
                    sp
                })
                .collect();
            db.ingest_spans(batch).unwrap();
            if phase == "flushed_10_segs" {
                db.flush().unwrap();
            }
        }

        let sql = "SELECT span_id, attributes.cost FROM spans ORDER BY attributes.cost DESC LIMIT 3";
        let rows = db
            .query_as_role(sql, Some("proj_reader"))
            .unwrap()
            .rows;
        let got_ids: Vec<String> = rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or("").to_string())
            .collect();
        let got_vals: Vec<i64> = rows.iter().map(|r| r[1].as_i64().unwrap_or(-1)).collect();
        assert_eq!(
            got_ids,
            vec!["step-1", "step-3", "step-5"],
            "{phase} RLS caller ids mismatch"
        );
        assert_eq!(
            got_vals,
            vec![999, 997, 995],
            "{phase} RLS caller vals mismatch"
        );
    }
}
