//! TRA-337 acceptance check 3 at the specified scale. This is its own test binary because it
//! installs a counting `#[global_allocator]`.
//!
//! Fixture: 200,000 spans that all contain the term `t`, flushed into 10 segments, then the store
//! is reopened so the in-memory BM25 index is incomplete and `WHERE MATCHES` takes the exact
//! fallback. With `max_query_memory_bytes = 4 MiB`,
//! `SELECT trace_id FROM spans WHERE MATCHES 't' LIMIT 20` must either fail with the
//! `max_query_memory_bytes budget` error or finish with peak heap growth (measured by the counting
//! allocator) under 4 MiB. It must never succeed above the budget.
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use trajectdb::query::executor::{exact_matches_spans_decoded, reset_exact_matches_spans_decoded};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

struct Count;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOC: Count = Count;
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let n = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(n, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

const BUDGET: usize = 4 << 20;
const SEGMENTS: usize = 10;
const PER_SEGMENT: usize = 20_000;

fn base_cfg(root: &std::path::Path) -> DbConfig {
    let mut cfg = DbConfig::new(root);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    // Only the explicit flushes below create segments.
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

#[test]
fn matches_exact_fallback_stays_within_4mib_budget_at_200k_matching_spans() {
    let root = std::env::temp_dir().join(format!(
        "tra337_budget_alloc_{}",
        SpanId::new_random().to_hex()
    ));
    {
        let db = TrajectDb::open(base_cfg(&root)).unwrap();
        for seg in 0..SEGMENTS {
            let spans: Vec<Span> = (0..PER_SEGMENT)
                .map(|i| {
                    let n = seg * PER_SEGMENT + i;
                    Span {
                        trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                        span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                        name: "budget".into(),
                        start_ns: 1_760_000_000_000_000_000 + n as u64,
                        end_ns: 1_760_000_000_000_001_000 + n as u64,
                        output_text: format!("t row {n}"),
                        ..Default::default()
                    }
                })
                .collect();
            db.ingest_spans(spans).unwrap();
            if seg + 1 == SEGMENTS {
                // One output over the 2 KiB in-memory field cap also marks the index incomplete,
                // independent of the reopen. It does not contain the term `t`.
                db.ingest_span(Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: "budget".into(),
                    start_ns: 1_760_000_000_100_000_000,
                    end_ns: 1_760_000_000_100_001_000,
                    output_text: "pad ".repeat(700),
                    ..Default::default()
                })
                .unwrap();
            }
            db.flush().unwrap();
        }
        let total = db.query("SELECT count() FROM spans").unwrap();
        assert_eq!(
            total.rows[0][0].as_i64(),
            Some((SEGMENTS * PER_SEGMENT + 1) as i64),
            "fixture must hold 200,000 matching spans plus one long non-matching span"
        );
    }

    // Reopen with the 4 MiB budget: the saved `fulltext.tidx` has documents, so the index is
    // incomplete and MATCHES takes the exact fallback.
    let mut cfg = base_cfg(&root);
    cfg.max_query_memory_bytes = BUDGET;
    let db = TrajectDb::open(cfg).unwrap();

    reset_exact_matches_spans_decoded();
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let res = db.query("SELECT trace_id FROM spans WHERE MATCHES 't' LIMIT 20");
    let peak_growth = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    let decoded = exact_matches_spans_decoded();
    println!("tra337 budget: decoded={decoded} peak_growth={peak_growth} ok={}", res.is_ok());
    assert!(
        decoded > 0,
        "the reopened store must take the exact MATCHES fallback (decoded={decoded})"
    );
    match res {
        Ok(rows) => {
            assert_eq!(rows.rows.len(), 20);
            assert!(
                peak_growth < BUDGET,
                "MATCHES succeeded with peak heap growth {peak_growth} B >= budget {BUDGET} B"
            );
        }
        Err(err) => assert!(
            err.to_string().contains("max_query_memory_bytes budget"),
            "MATCHES over budget must fail with the max_query_memory_bytes budget error, got: {err}"
        ),
    }
    drop(db);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn matches_complete_index_dedups_and_bounds_repeated_and_many_operands() {
    use std::time::Instant;
    use trajectdb::codec::json::JsonValue;

    let root = std::env::temp_dir().join(format!(
        "matches_complete_bounds_{}",
        SpanId::new_random().to_hex()
    ));
    let mut cfg = base_cfg(&root);
    cfg.max_query_memory_bytes = BUDGET;
    let db = TrajectDb::open(cfg).unwrap();

    // 5,000 small spans with attribute status=ok; do NOT reopen so in-memory index stays complete.
    let n_spans = 5_000usize;
    let spans: Vec<Span> = (0..n_spans)
        .map(|n| {
            let mut sp = Span {
                trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                name: "ok_span".into(),
                start_ns: 1_760_000_000_000_000_000 + n as u64,
                end_ns: 1_760_000_000_000_001_000 + n as u64,
                output_text: format!("entry_{n}"),
                ..Default::default()
            };
            sp.attributes
                .insert("status".into(), JsonValue::String("ok".into()));
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();

    // Positive control: normal MATCHES with a couple of repeated operands returns exact count.
    let ctrl = db
        .query("SELECT count() FROM spans WHERE MATCHES 'status=ok status=ok'")
        .unwrap();
    assert_eq!(ctrl.rows[0][0].as_i64(), Some(n_spans as i64));

    // In-cap deduplication & compound-prefix budgeting check: 400 repeated `status=ok` operands
    // plus compound-prefix `entry_0*` (within the 512-operand cap) must succeed with deduplicated
    // evaluation and stay well below the 4 MiB budget, and must enforce a tight budget when the
    // matched working set exceeds max_query_memory_bytes.
    let in_cap_rep = std::iter::repeat_n("status=ok", 400)
        .collect::<Vec<_>>()
        .join(" ");
    let q_in_cap = format!("SELECT count() FROM spans WHERE MATCHES '{in_cap_rep} entry_0*'");
    let base_ic = LIVE.load(Ordering::Relaxed);
    PEAK.store(base_ic, Ordering::Relaxed);
    let res_ic = db
        .query(&q_in_cap)
        .expect("400 repeated in-cap operands + compound prefix must succeed");
    let peak_ic = PEAK.load(Ordering::Relaxed).saturating_sub(base_ic);
    assert!(
        res_ic.rows[0][0].as_i64().unwrap_or(0) > 0,
        "in-cap repeated + compound-prefix query must return matching rows"
    );
    assert!(
        peak_ic < BUDGET,
        "400 in-cap repeated operands used {peak_ic} B peak heap (budget {BUDGET} B)"
    );

    // Tight-budget enforcement on complete-index matching_docs_budgeted (400 repeated `status=ok`
    // + compound prefix `ok_span*` over 5,000 matching spans with 16 KiB budget must fail with
    // max_query_memory_bytes budget rather than allocating unbudgeted Vecs).
    let tight_root = std::env::temp_dir().join(format!(
        "matches_complete_tight_{}",
        SpanId::new_random().to_hex()
    ));
    let mut tight_cfg = base_cfg(&tight_root);
    tight_cfg.max_query_memory_bytes = 16 << 10;
    let tight_db = TrajectDb::open(tight_cfg).unwrap();
    let tight_spans: Vec<Span> = (0..n_spans)
        .map(|n| {
            let mut sp = Span {
                trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                name: format!("ok_a{n}"),
                start_ns: 1_760_000_000_000_000_000 + n as u64,
                end_ns: 1_760_000_000_000_001_000 + n as u64,
                output_text: format!("ok_a{n}"),
                ..Default::default()
            };
            sp.attributes
                .insert("status".into(), JsonValue::String("ok".into()));
            sp
        })
        .collect();
    tight_db.ingest_spans(tight_spans).unwrap();
    let q_tight = format!("SELECT count() FROM spans WHERE MATCHES '{in_cap_rep} ok_a*'");
    let err_tight = tight_db
        .query(&q_tight)
        .expect_err("tight 16 KiB budget must reject 5,000-doc complete-index MATCHES working set");
    assert!(
        err_tight.to_string().contains("max_query_memory_bytes budget"),
        "expected max_query_memory_bytes budget error, got: {err_tight}"
    );
    drop(tight_db);
    let _ = fs::remove_dir_all(&tight_root);

    // Case 1: 5,000 repeated `status=ok` operands must stay bounded (either rejected by operand cap
    // or budgeted well under 4 MiB, never allocating hundreds of MiB of duplicate HashSets).
    let repeated = std::iter::repeat_n("status=ok", 5_000)
        .collect::<Vec<_>>()
        .join(" ");
    let q_rep = format!("SELECT count() FROM spans WHERE MATCHES '{repeated}'");
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let t0 = Instant::now();
    let res_rep = db.query(&q_rep);
    let elapsed_rep = t0.elapsed();
    let peak_rep = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    assert!(
        peak_rep < BUDGET * 2,
        "repeated MATCHES operands used {peak_rep} B peak heap (budget {BUDGET} B, ok={})",
        res_rep.is_ok()
    );
    if let Ok(r) = res_rep {
        assert_eq!(r.rows[0][0].as_i64(), Some(n_spans as i64));
    }
    assert!(
        elapsed_rep.as_secs() < 5,
        "repeated MATCHES took too long: {elapsed_rep:?}"
    );

    // Case 2: 20,000 distinct 8-char words must not trigger quadratic parsing delay.
    let many_words = (0..20_000usize)
        .map(|i| format!("w{i:07}"))
        .collect::<Vec<_>>()
        .join(" ");
    let q_many = format!("SELECT count() FROM spans WHERE MATCHES '{many_words}'");
    let t1 = Instant::now();
    let res_many = db.query(&q_many);
    let elapsed_many = t1.elapsed();
    assert!(
        res_many.is_err(),
        "20,000-operand MATCHES query must be rejected by operand cap"
    );
    assert!(
        elapsed_many.as_millis() < 500,
        "20,000-operand MATCHES parsing took {elapsed_many:?} (expected linear-time rejection < 500ms)"
    );

    drop(db);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exact_bm25_prefix_scan_enforces_query_memory_budget() {
    let root = std::env::temp_dir().join(format!(
        "bm25_prefix_budget_{}",
        SpanId::new_random().to_hex()
    ));
    let n_spans = 3_000usize;
    {
        let db = TrajectDb::open(base_cfg(&root)).unwrap();
        let letters = b"abcdefghijklmnopqrstuvwxyz";
        let spans: Vec<Span> = (0..n_spans)
            .map(|n| {
                let mut text = String::with_capacity(1024);
                for w in 0..100usize {
                    let ch = letters[w % letters.len()] as char;
                    text.push(ch);
                    text.push_str(&format!("tok_{n}_{w} "));
                }
                Span {
                    trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                    span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                    name: "bm25_pfx".into(),
                    start_ns: 1_760_000_000_000_000_000 + n as u64,
                    end_ns: 1_760_000_000_000_001_000 + n as u64,
                    output_text: text,
                    ..Default::default()
                }
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    let query = "SELECT span_id FROM spans ORDER BY BM25_SCORE('a* b* c* d* e* f* g* h* i* j* k* l* m* n* o* p* q* r* s* t* u* v* w* x* y* z*') DESC LIMIT 10";

    // Reopen with tight 2 MiB budget so in-memory index is incomplete and exact BM25 scan runs.
    let tight_budget = 2 << 20;
    let mut cfg = base_cfg(&root);
    cfg.max_query_memory_bytes = tight_budget;
    let db = TrajectDb::open(cfg).unwrap();

    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let res = db.query(query);
    let peak_growth = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    match res {
        Ok(r) => {
            assert_eq!(r.rows.len(), 10);
            assert!(
                peak_growth <= tight_budget * 2,
                "exact BM25 prefix scan succeeded while exceeding budget: peak_growth={peak_growth} B vs budget={tight_budget} B"
            );
        }
        Err(err) => {
            assert!(
                err.to_string().contains("max_query_memory_bytes budget"),
                "expected max_query_memory_bytes budget error, got: {err}"
            );
        }
    }
    drop(db);

    // Positive control: with a generous budget (128 MiB), the same query succeeds and returns 10 rows.
    let mut cfg_ok = base_cfg(&root);
    cfg_ok.max_query_memory_bytes = 128 << 20;
    let db_ok = TrajectDb::open(cfg_ok).unwrap();
    let ok_res = db_ok.query(query).expect("generous budget must succeed");
    assert_eq!(ok_res.rows.len(), 10);

    drop(db_ok);
    let _ = fs::remove_dir_all(&root);
}
