//! Regression tests verifying that in-memory `FullTextIndex` compacts tombstoned documents and
//! dead postings rather than accumulating unbounded slots and terms across repeated LWW span
//! updates, while preserving exact BM25 scores, tenant scopes, and `primary_doc_count`.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::storage::fulltext::FullTextIndex;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_ft_compact_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_ids(idx: u64) -> (TraceId, SpanId) {
    let mut tb = [0u8; 16];
    tb[8..16].copy_from_slice(&idx.to_be_bytes());
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&(idx + 1).to_be_bytes());
    (TraceId(tb), SpanId(sb))
}

/// Positive control: basic insert, update, and BM25 search return only the live document revision.
#[test]
fn fulltext_basic_update_positive_control() {
    let mut idx = FullTextIndex::new();
    let (tid, sid) = make_ids(1);
    idx.index_document_scoped("tenant_a", tid, sid, &["alpha oldterm"], &[]);
    assert_eq!(idx.doc_count(), 1);
    assert_eq!(idx.search("oldterm", 10).len(), 1);

    assert!(idx.remove_document(tid, sid));
    idx.index_document_scoped("tenant_a", tid, sid, &["alpha newterm"], &[]);
    assert_eq!(idx.doc_count(), 1);
    assert_eq!(idx.search("oldterm", 10).len(), 0);
    assert_eq!(idx.search("newterm", 10).len(), 1);
    assert!(idx.has_scoped_document("tenant_a", tid, sid));
}

/// Repeated `remove_document` + `index_document_scoped` updates over a small live corpus must
/// compact dead document slots and dead postings in memory so doc IDs and `term_count()` stay
/// bounded while BM25 scores match a freshly built index.
#[test]
fn fulltext_repeated_updates_compact_tombstones_and_preserve_bm25_scores() {
    let mut idx = FullTextIndex::new();
    let live_docs = 64usize;
    let rounds = 80usize; // 5,120 updates -> >4x tombstone compaction threshold

    let mut max_doc_id = 0u32;
    for r in 0..rounds {
        for i in 0..live_docs {
            let (tid, sid) = make_ids((i + 1) as u64);
            if r > 0 {
                assert!(idx.remove_document(tid, sid));
            }
            let text = format!("sharedneedle doc{i} uniquer{r}d{i}");
            let tenant = if i % 2 == 0 { "tenant_a" } else { "tenant_b" };
            let doc_id = idx.index_document_scoped(tenant, tid, sid, &[&text], &[]);
            max_doc_id = max_doc_id.max(doc_id);
        }
    }

    assert_eq!(idx.doc_count(), live_docs);
    assert_eq!(idx.primary_doc_count(), live_docs);
    assert!(
        max_doc_id < 2_500,
        "expected in-memory compaction to recycle doc slots well below total updates; got max_doc_id={max_doc_id}"
    );
    assert!(
        idx.term_count() < 2_500,
        "expected dead revision terms to be compacted from postings; got term_count={}",
        idx.term_count()
    );

    // Build a fresh reference index with only the final round and verify exact BM25 parity.
    let mut fresh = FullTextIndex::new();
    let final_r = rounds - 1;
    for i in 0..live_docs {
        let (tid, sid) = make_ids((i + 1) as u64);
        let text = format!("sharedneedle doc{i} uniquer{final_r}d{i}");
        let tenant = if i % 2 == 0 { "tenant_a" } else { "tenant_b" };
        fresh.index_document_scoped(tenant, tid, sid, &[&text], &[]);
    }

    let hits_compacted = idx.search("sharedneedle", live_docs);
    let hits_fresh = fresh.search("sharedneedle", live_docs);
    assert_eq!(hits_compacted.len(), live_docs);
    assert_eq!(hits_fresh.len(), live_docs);
    for (a, b) in hits_compacted.iter().zip(hits_fresh.iter()) {
        assert!(
            (a.score - b.score).abs() < 1e-12,
            "BM25 score mismatch after in-memory compaction: {} vs {}",
            a.score,
            b.score
        );
    }

    // Old revision terms must no longer match; final revision terms and tenant scopes must match.
    assert!(idx.search("uniquer0d0", 10).is_empty());
    assert_eq!(idx.search(&format!("uniquer{final_r}d0"), 10).len(), 1);
    let (t0, s0) = make_ids(1);
    assert!(idx.has_scoped_document("tenant_a", t0, s0));
    assert!(!idx.has_scoped_document("tenant_b", t0, s0));

    // Bulk trace removal + scoped removal also compact tombstones cleanly.
    let mut traces_to_remove = HashSet::new();
    for i in 0..32 {
        let (tid, _) = make_ids((i + 1) as u64);
        traces_to_remove.insert(tid);
    }
    let removed = idx.remove_traces(&traces_to_remove);
    assert_eq!(removed, 32);
    assert_eq!(idx.doc_count(), 32);
    assert_eq!(idx.primary_doc_count(), 32);

    // Verify serialization round-trip after compaction.
    let bytes = idx.to_bytes().unwrap();
    let decoded = FullTextIndex::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.doc_count(), 32);
    assert_eq!(decoded.search("sharedneedle", 64).len(), 32);
}

/// Non-primary appended documents (e.g. voice/media transcripts) must keep accurate
/// `primary_doc_count` and `has_non_primary_docs` across in-memory tombstone compaction.
#[test]
fn fulltext_compaction_preserves_non_primary_doc_accounting() {
    let mut idx = FullTextIndex::new();
    let (orphan_t, orphan_s) = make_ids(999_999);
    idx.append_to_document_scoped("tenant_x", orphan_t, orphan_s, &["orphan_transcript"], &[]);
    assert_eq!(idx.doc_count(), 1);
    assert_eq!(idx.primary_doc_count(), 0);
    assert!(idx.has_non_primary_docs());

    for r in 0..1_200u64 {
        let (tid, sid) = make_ids(10);
        if r > 0 {
            idx.remove_document_scoped("tenant_x", tid, sid);
        }
        let txt = format!("primrev{r}");
        idx.index_document_scoped("tenant_x", tid, sid, &[&txt], &[]);
    }

    assert_eq!(idx.doc_count(), 2);
    assert_eq!(idx.primary_doc_count(), 1);
    assert!(idx.has_non_primary_docs());
    assert_eq!(idx.search("orphan_transcript", 10).len(), 1);
    assert_eq!(idx.search("primrev1199", 10).len(), 1);
    assert_eq!(idx.search("primrev0", 10).len(), 0);
    assert!(
        idx.term_count() < 1_100,
        "expected scoped removals to compact dead terms; got term_count={}",
        idx.term_count()
    );
}

/// End-to-end SQL LWW span upsert trigger: repeatedly updating the same spans with rising
/// `_version` via `INSERT INTO spans` must compact tombstones in the engine's in-memory BM25
/// index so `db.stats().fulltext_terms` stays bounded without requiring `VACUUM`.
#[test]
fn sql_lww_span_updates_keep_inmem_fulltext_terms_bounded() {
    let g = DirGuard(temp_dir("sql_lww"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    let span_count = 40usize;
    let versions = 65usize; // 2,600 total revisions (> 2x 1,024 compaction threshold)
    for ver in 1..=versions {
        let mut values = Vec::with_capacity(span_count);
        for i in 0..span_count {
            let tid = format!("{:032x}", i + 1);
            let sid = format!("{:016x}", i + 1);
            values.push(format!(
                "('{tid}','{sid}','s{i}','commonphrase revtok{ver}s{i}',{ver})"
            ));
        }
        let sql = format!(
            "INSERT INTO spans (trace_id, span_id, name, output_text, _version) VALUES {}",
            values.join(",")
        );
        db.query(&sql).unwrap();
    }

    // Run a BM25 query to synchronize the background indexer and verify search correctness.
    let latest_cnt = db
        .query(&format!(
            "SELECT count() FROM spans WHERE MATCHES 'revtok{versions}s0'"
        ))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(latest_cnt, 1, "latest revision token must match");

    let stale_cnt = db
        .query("SELECT count() FROM spans WHERE MATCHES 'revtok1s0'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(stale_cnt, 0, "superseded revision token must not match");

    let common_cnt = db
        .query("SELECT count() FROM spans WHERE MATCHES 'commonphrase'")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(common_cnt, span_count as i64);

    let stats = db.stats().unwrap();
    assert_eq!(stats.fulltext_docs, span_count);
    assert!(
        stats.fulltext_terms < 1_800,
        "expected tombstoned LWW revisions to be compacted from in-memory BM25 index without VACUUM; got fulltext_terms={} for {} live spans",
        stats.fulltext_terms,
        span_count
    );
}
