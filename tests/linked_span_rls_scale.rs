//! Separate binary so concurrent tests cannot contribute to the point-lookup peak.
//! Both the default test profile and release load 2M foreign spans per storage mode.
#[path = "linked_span_rls/fixtures.rs"]
mod fixtures;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use fixtures::{CountingStore, Dir, autocomplete, roles, score, span};
use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
use trajectdb::model::ids::TraceId;
use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};
use trajectdb::{DbConfig, TrajectDb};

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: allocation and deallocation delegate unchanged to System. The counters
// neither allocate nor touch the returned memory.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller supplies the GlobalAlloc layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let prior = LIVE.fetch_add(layout.size(), Relaxed);
            PEAK.fetch_max(prior + layout.size(), Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: ptr came from System with this same layout.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[test]
fn bounded_point_lookup_and_autocomplete() -> Result<()> {
    let batch_rows = 100_000u64;
    for remote in [false, true] {
        let dir = Dir::default();
        let mut cfg = DbConfig::new(dir.0.join("db"));
        cfg.max_query_ms = Some(1000);
        cfg.enable_query_cache = false;
        cfg.auto_sketch_embeddings = false;
        cfg.disable_inmem_secondary_indexes = true;
        let mut db = TrajectDb::open(cfg)?;
        let store = Arc::new(CountingStore::default());
        if remote {
            let cfg = StatelessS3Config::new("scale", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(store.clone(), cfg, None)?));
        }
        for batch in 0..20u64 {
            let projects = [format!("foreign-{}", 2 * batch), format!("foreign-{}", 2 * batch + 1)];
            let spans = (0..batch_rows).map(|row| {
                let tid = 1 + batch * 1024 + row % 1024;
                span(TraceId(u128::from(tid).to_be_bytes()), row + 1, &projects[(row % 2) as usize])
            }).collect();
            db.ingest_spans(spans)?;
            db.flush()?;
        }
        let target = TraceId([0xaa; 16]);
        let mut own = span(target, 1, "acme");
        own.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans(vec![own])?;
        db.flush()?;
        db.put_scores(vec![score(target, None, "trace"), score(target, Some(1), "span")])?;
        roles(&db)?;
        let sql = format!("SELECT name, value_num FROM scores WHERE trace_id = '{}' ORDER BY name", target.to_hex());
        let control = db.query_as_role(&sql, Some("owner_su"))?;
        assert_eq!(control.rows.len(), 2);
        if remote {
            store.attach_cold_reader(&mut db, &dir)?;
        }
        let segments = db.stateless_s3().map(|s| s.list_active_segments()).transpose()?;
        store.take_reads();
        let baseline = LIVE.load(Relaxed);
        PEAK.store(baseline, Relaxed);
        let lookup = db.query_as_role(&sql, Some("tenant_reader"))?;
        let peak = PEAK.load(Relaxed).saturating_sub(baseline);
        assert_eq!(lookup.rows, control.rows);
        assert!(peak < 32 * 1024 * 1024, "lookup grew heap by {peak} bytes");
        assert_eq!(lookup.segments_scanned, 0);
        assert_eq!(lookup.segments_pruned, 0);
        let lookup_log = db.recent_queries(1)?;
        assert_eq!(lookup_log[0].segments_scanned, 1);
        assert!(lookup_log[0].segments_pruned >= 20);
        if let Some(segments) = segments {
            let reads = store.take_reads();
            assert!(!reads.is_empty(), "cold tenant lookup fetched no segment objects");
            for key in reads.keys() {
                assert!(segments.iter().any(|s| &s.object_key == key && s.may_contain_trace(&target)), "{key}");
            }
        }
        let miss = "SELECT name, value_num FROM scores WHERE trace_id = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'";
        assert!(db.query_as_role(miss, Some("owner_su"))?.rows.is_empty());
        let empty = db.query_as_role(miss, Some("tenant_reader"))?;
        assert!(empty.rows.is_empty());
        assert_eq!(empty.segments_scanned, 0);
        assert_eq!(empty.segments_pruned, 0);
        let empty_log = db.recent_queries(1)?;
        assert_eq!(empty_log[0].segments_scanned, 0);
        assert_eq!(empty_log[0].segments_pruned, 0);
        assert!(store.take_reads().is_empty());
        let own = autocomplete(&db, "ll");
        assert_eq!(own.status, 200);
        assert!(String::from_utf8_lossy(&own.body).contains("llm.model_name"));
        let other = autocomplete(&db, "globex");
        assert_eq!(other.status, 200);
        assert!(!String::from_utf8_lossy(&other.body).contains("globex_internal_key"));
    }
    Ok(())
}
