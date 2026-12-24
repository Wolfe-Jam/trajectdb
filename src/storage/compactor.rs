//! Object-Store-First Versioned Manifest Catalog (`If-None-Match: *` Atomic CAS with
//! Commit-Nonce Ambiguity Resolution) & Distributed Stateless Compaction Worker with
//! Deferred Grace-Period Garbage Collection!
//!
//! Guarantees at petabyte scale (matching Snowflake / ClickHouse SharedMergeTree / Turbopuffer):
//! - Compute pods are 100% stateless and boot directly from `{prefix}/manifests/v{epoch:016}.json`.
//! - Every manifest commit carries a unique random `commit_nonce`. If S3 conditional `PUT If-None-Match: *`
//!   returns `412` OR an ambiguous transport/5xx error (lost response), `try_commit` reads back
//!   `manifest_key(epoch)` and checks `commit_nonce` — so a lost HTTP response NEVER tricks a compactor
//!   into deleting its own newly committed live segment!
//! - Compaction NEVER deletes replaced input segments immediately; instead it appends them to the
//!   manifest's `retired_segments` tombstone queue with `retired_at_ns`. `gc_retired_segments(grace_period_ns)`
//!   waits for the grace period to elapse, deletes retired objects first, and commits tombstone removal via CAS
//!   only for confirmed deletions so failed deletes remain queued for retry!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::{
    now_unix_nanos, SpanId, TraceId, ATTR_RAW_SPAN_ID, ATTR_RLS_TENANT_SCOPE,
};
use crate::model::span::{lww_winner_replaces, Span, SpanLwwKey, SpanLwwMerger};
use crate::storage::catalog_v3::{CatalogV3, SegmentCatalogInput, DEFAULT_MAX_CACHED_LEAVES};
use crate::storage::columnar_seg::{ColMask, ColumnarSegment, ColumnarStore};
use crate::storage::eval_lsm::EvalLsmStore;
use crate::storage::object_store::ObjectStore;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSegmentEntry {
    pub segment_id: u64,
    pub filename: String,
    pub object_key: String,
    pub file_size_bytes: u64,
    pub row_count: u64,
    pub min_start_ns: u64,
    pub max_start_ns: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
}

impl ManifestSegmentEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("segment_id".into(), JsonValue::Int(self.segment_id as i64));
        m.insert("filename".into(), JsonValue::String(self.filename.clone()));
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        m.insert(
            "file_size_bytes".into(),
            JsonValue::Int(self.file_size_bytes as i64),
        );
        m.insert("row_count".into(), JsonValue::Int(self.row_count as i64));
        m.insert(
            "min_start_ns".into(),
            JsonValue::Int(self.min_start_ns as i64),
        );
        m.insert(
            "max_start_ns".into(),
            JsonValue::Int(self.max_start_ns as i64),
        );
        m.insert("min_lsn".into(), JsonValue::Int(self.min_lsn as i64));
        m.insert("max_lsn".into(), JsonValue::Int(self.max_lsn as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let segment_id = v
            .get("segment_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("manifest segment missing segment_id".into()))?;
        let filename = v
            .get("filename")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest segment missing filename".into()))?
            .to_string();
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest segment missing object_key".into()))?
            .to_string();
        let file_size_bytes = v
            .get("file_size_bytes")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("manifest segment missing file_size_bytes".into())
            })?;
        let row_count = v.get("row_count").and_then(|x| x.as_u64()).unwrap_or(0);
        let min_start_ns = v.get("min_start_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let max_start_ns = v.get("max_start_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let min_lsn = v.get("min_lsn").and_then(|x| x.as_u64()).unwrap_or(0);
        let max_lsn = v.get("max_lsn").and_then(|x| x.as_u64()).unwrap_or(0);
        Ok(Self {
            segment_id,
            filename,
            object_key,
            file_size_bytes,
            row_count,
            min_start_ns,
            max_start_ns,
            min_lsn,
            max_lsn,
        })
    }
}

/// Tombstone entry for deferred grace-period garbage collection of compacted segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredSegmentEntry {
    pub object_key: String,
    pub retired_at_ns: u64,
    pub retired_at_epoch: u64,
}

impl RetiredSegmentEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        m.insert(
            "retired_at_ns".into(),
            JsonValue::Int(self.retired_at_ns as i64),
        );
        m.insert(
            "retired_at_epoch".into(),
            JsonValue::Int(self.retired_at_epoch as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("retired segment missing object_key".into()))?
            .to_string();
        let retired_at_ns = v.get("retired_at_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let retired_at_epoch = v
            .get("retired_at_epoch")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        Ok(Self {
            object_key,
            retired_at_ns,
            retired_at_epoch,
        })
    }
}

/// Remote Eval LSM `.tsst` entry tracked in `ObjectStoreManifest` so stateless compute pods
/// transparently serve scores, RL signals, voice sessions, media tracks, roles, and views from S3!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEvalSstEntry {
    pub sst_id: u64,
    pub level: u8,
    pub filename: String,
    pub object_key: String,
    pub file_size_bytes: u64,
}

impl ManifestEvalSstEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("sst_id".into(), JsonValue::Int(self.sst_id as i64));
        m.insert("level".into(), JsonValue::Int(self.level as i64));
        m.insert("filename".into(), JsonValue::String(self.filename.clone()));
        m.insert(
            "object_key".into(),
            JsonValue::String(self.object_key.clone()),
        );
        m.insert(
            "file_size_bytes".into(),
            JsonValue::Int(self.file_size_bytes as i64),
        );
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let sst_id = v
            .get("sst_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("manifest eval_sst missing sst_id".into()))?;
        let level = v.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
        let filename = v
            .get("filename")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest eval_sst missing filename".into()))?
            .to_string();
        let object_key = v
            .get("object_key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("manifest eval_sst missing object_key".into()))?
            .to_string();
        let file_size_bytes = v
            .get("file_size_bytes")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| {
                DbError::Corruption("manifest eval_sst missing file_size_bytes".into())
            })?;
        Ok(Self {
            sst_id,
            level,
            filename,
            object_key,
            file_size_bytes,
        })
    }
}

/// Maximum inline segment entries before freezing older entries into an immutable
/// Iceberg-style manifest partition file (`{prefix}/manifests/part_{epoch}_{nonce}.json`)
/// so every CAS commit remains O(1) KB even at 1,000,000+ segments!
const INLINE_MANIFEST_SEGMENTS_LIMIT: usize = 256;

/// Immutable, monotonically versioned object-store manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectStoreManifest {
    pub epoch: u64,
    pub parent_epoch: u64,
    /// Logical shard and committed log position included in this replica's published data.
    /// Manifest epochs and local WAL LSNs are not comparable across replicas.
    pub raft_checkpoint: Option<RaftCheckpoint>,
    pub flushed_lsn: u64,
    pub next_segment_id: u64,
    pub created_ns: u64,
    pub writer_id: String,
    /// A distinct storage owner for maintenance commits. For direct commits and
    /// legacy manifests the writer itself owns the WAL sequence space.
    pub owner_id: Option<String>,
    /// Unique random per-commit nonce enabling exact ambiguity resolution after lost S3 responses!
    pub commit_nonce: String,
    /// Inline delta segments (bounded <= `INLINE_MANIFEST_SEGMENTS_LIMIT` during normal commits).
    pub segments: Vec<ManifestSegmentEntry>,
    /// Immutable Iceberg-style sub-manifest partition object keys holding historical segments.
    pub segment_list_refs: Vec<String>,
    /// Remote Eval LSM `.tsst` files published alongside columnar segments.
    pub eval_ssts: Vec<ManifestEvalSstEntry>,
    /// Deferred GC queue of replaced segments awaiting grace-period expiration before physical delete.
    pub retired_segments: Vec<RetiredSegmentEntry>,
    /// Optional 2-level hierarchical `CatalogV3` root manifest key (`{prefix}/catalog_v3/root_e*.catv3`)
    /// enabling O(1) lazy cold-segment pruning for stateless reader pods.
    pub catalog_v3_root_key: Option<String>,
    /// Optional object-store custom tables manifest key (`{prefix}/custom_tables/...`) protected from GC
    /// while referenced by surviving epochs within the reader grace window.
    pub custom_tables_manifest_key: Option<String>,
    /// Whether segments under this manifest may require read-time span deduplication (LWW versions,
    /// tombstones, or unversioned duplicate `(trace_id, span_id)` rewrites).
    /// - `Some(false)`: every writer publishing to this manifest tracked unversioned rewrites and
    ///   observed zero duplicates or LWW rows.
    /// - `Some(true)`: at least one writer observed an LWW row or unversioned duplicate rewrite;
    ///   stateless readers must enable read-time dedup.
    /// - `None`: legacy manifest written before this field existed (unknown duplicate state).
    pub span_dedup_needed: Option<bool>,
}

#[derive(Debug, Clone, Copy)]
pub struct RaftCheckpoint {
    pub shard_id: u32,
    pub applied_index: u64,
    /// Wall-clock time (Unix nanoseconds) up to which the writer had applied every entry its Raft
    /// group had committed, taken when it captured this checkpoint; 0 when unknown. On a
    /// follower it is the time the follower received, from its current-term leader, a commit
    /// index it has since applied; on a leader it is the time of an apply pass that ended
    /// caught up while the leader held a quorum. It never advances without leader or quorum
    /// contact. The published data therefore holds every write the leader had committed when it
    /// sent that index (up to the transit time of that message), so a reader reports
    /// `now - captured_ns` as a bound on its staleness. Stored in the manifest as
    /// `raft_checkpoint_ns`, which earlier releases ignore. It is advisory: two checkpoints that
    /// name the same shard and index are equal whatever their times, so compaction and
    /// garbage collection carry it forward unchanged and a flush without new entries does not
    /// publish a new manifest just to refresh it.
    pub captured_ns: u64,
}

impl PartialEq for RaftCheckpoint {
    fn eq(&self, other: &Self) -> bool {
        self.shard_id == other.shard_id && self.applied_index == other.applied_index
    }
}

impl Eq for RaftCheckpoint {}

impl RaftCheckpoint {
    pub(crate) fn validate_successor(self, next: Option<Self>) -> Result<()> {
        if next.is_some_and(|n| n.shard_id == self.shard_id && n.applied_index >= self.applied_index) {
            return Ok(());
        }
        Err(DbError::Storage(format!(
            "invalid Raft checkpoint transition for object-store prefix: {self:?} -> {next:?}"
        )))
    }
}

impl ObjectStoreManifest {
    pub fn empty(writer_id: impl Into<String>) -> Self {
        Self {
            epoch: 0,
            parent_epoch: 0,
            raft_checkpoint: None,
            flushed_lsn: 0,
            next_segment_id: 1,
            created_ns: now_unix_nanos(),
            writer_id: writer_id.into(),
            owner_id: None,
            commit_nonce: SpanId::new_random().to_hex(),
            segments: Vec::new(),
            segment_list_refs: Vec::new(),
            eval_ssts: Vec::new(),
            retired_segments: Vec::new(),
            catalog_v3_root_key: None,
            custom_tables_manifest_key: None,
            span_dedup_needed: Some(false),
        }
    }

    /// Combine this manifest's `span_dedup_needed` state with a newly appended batch whose writer
    /// reports `writer_dedup_needed`:
    /// - `Some(true)` if either side needs dedup.
    /// - `Some(false)` only when `self` is empty or `Some(false)` and `writer_dedup_needed` is
    ///   `Some(false)`.
    /// - `None` otherwise (preserving unknown status for legacy non-empty manifests or unchecked
    ///   writers).
    pub fn merge_span_dedup_needed(&self, writer_dedup_needed: Option<bool>) -> Option<bool> {
        if self.span_dedup_needed == Some(true) || writer_dedup_needed == Some(true) {
            return Some(true);
        }
        let base_known_clean = self.span_dedup_needed == Some(false)
            || (self.segments.is_empty() && self.segment_list_refs.is_empty());
        if base_known_clean && writer_dedup_needed == Some(false) {
            Some(false)
        } else {
            None
        }
    }

    pub fn storage_owner(&self) -> &str {
        self.owner_id.as_deref().unwrap_or(&self.writer_id)
    }

    pub(crate) fn allow_watermark(
        &self,
        prefix: &str,
        local_node_id: Option<&str>,
        has_local_wal: bool,
    ) -> Result<bool> {
        let owner = self.storage_owner();
        let exact_owner = local_node_id.is_some_and(|nid| !nid.is_empty() && owner == nid);
        let foreign_owner = local_node_id.is_some_and(|nid| !owner.is_empty() && owner != nid);
        if foreign_owner && has_local_wal {
            return Err(DbError::InvalidArgument(format!(
                "refusing to mount shared S3 prefix '{prefix}' owned by '{owner}' on node '{}' with unflushed local WAL. Restore the matching --node-id and --object-store-prefix before replay",
                local_node_id.unwrap_or("")
            )));
        }
        Ok(if has_local_wal { exact_owner } else { !foreign_owner })
    }

    /// Resolve all live segments across immutable `segment_list_refs` partitions AND inline `segments`.
    pub fn all_segments(&self, store: &dyn ObjectStore) -> Result<Vec<ManifestSegmentEntry>> {
        if self.segment_list_refs.is_empty() {
            return Ok(self.segments.clone());
        }
        let mut out = Vec::with_capacity(self.segments.len() + self.segment_list_refs.len() * 64);
        let mut seen = HashSet::new();
        for part_key in &self.segment_list_refs {
            let bytes = store.get(part_key)?;
            let s = std::str::from_utf8(&bytes)
                .map_err(|_| DbError::Corruption("non-utf8 manifest partition".into()))?;
            let v = json::parse(s)?;
            if let Some(arr) = v.as_array() {
                for sv in arr {
                    let entry = ManifestSegmentEntry::from_json(sv)?;
                    if seen.insert(entry.object_key.clone()) {
                        out.push(entry);
                    }
                }
            }
        }
        for entry in &self.segments {
            if seen.insert(entry.object_key.clone()) {
                out.push(entry.clone());
            }
        }
        Ok(out)
    }

    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("epoch".into(), JsonValue::Int(self.epoch as i64));
        m.insert(
            "parent_epoch".into(),
            JsonValue::Int(self.parent_epoch as i64),
        );
        if let Some(cp) = self.raft_checkpoint {
            m.insert("raft_shard_id".into(), JsonValue::Int(i64::from(cp.shard_id)));
            m.insert("raft_applied_index".into(), JsonValue::String(cp.applied_index.to_string()));
            if cp.captured_ns > 0 {
                m.insert(
                    "raft_checkpoint_ns".into(),
                    JsonValue::String(cp.captured_ns.to_string()),
                );
            }
        }
        m.insert("flushed_lsn".into(), JsonValue::Int(self.flushed_lsn as i64));
        m.insert(
            "next_segment_id".into(),
            JsonValue::Int(self.next_segment_id as i64),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert(
            "writer_id".into(),
            JsonValue::String(self.writer_id.clone()),
        );
        m.insert("owner_id".into(), JsonValue::String(self.storage_owner().to_string()));
        m.insert(
            "commit_nonce".into(),
            JsonValue::String(self.commit_nonce.clone()),
        );
        m.insert(
            "segments".into(),
            JsonValue::Array(self.segments.iter().map(|s| s.to_json()).collect()),
        );
        if !self.segment_list_refs.is_empty() {
            m.insert(
                "segment_list_refs".into(),
                JsonValue::Array(
                    self.segment_list_refs
                        .iter()
                        .map(|k| JsonValue::String(k.clone()))
                        .collect(),
                ),
            );
        }
        m.insert(
            "eval_ssts".into(),
            JsonValue::Array(self.eval_ssts.iter().map(|s| s.to_json()).collect()),
        );
        m.insert(
            "retired_segments".into(),
            JsonValue::Array(self.retired_segments.iter().map(|r| r.to_json()).collect()),
        );
        if let Some(ref cat_key) = self.catalog_v3_root_key
            && !cat_key.is_empty()
        {
            m.insert(
                "catalog_v3_root_key".into(),
                JsonValue::String(cat_key.clone()),
            );
        }
        if let Some(ref ct_key) = self.custom_tables_manifest_key
            && !ct_key.is_empty()
        {
            m.insert(
                "custom_tables_manifest_key".into(),
                JsonValue::String(ct_key.clone()),
            );
        }
        if let Some(dedup) = self.span_dedup_needed {
            m.insert("span_dedup_needed".into(), JsonValue::Bool(dedup));
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-utf8 ObjectStoreManifest".into()))?;
        let v = json::parse(s)?;
        let epoch = v
            .get("epoch")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("manifest missing epoch".into()))?;
        let parent_epoch = v.get("parent_epoch").and_then(|x| x.as_u64()).unwrap_or(0);
        let raft_checkpoint = match (v.get("raft_shard_id"), v.get("raft_applied_index")) {
            (None, None) => None,
            (Some(id), Some(index)) => Some(RaftCheckpoint {
                shard_id: id.as_u64().and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| DbError::Corruption("invalid manifest Raft shard".into()))?,
                applied_index: index.as_str().and_then(|n| n.parse().ok())
                    .ok_or_else(|| DbError::Corruption("invalid manifest Raft index".into()))?,
                // Advisory freshness time; a missing or unreadable value means unknown.
                captured_ns: v
                    .get("raft_checkpoint_ns")
                    .and_then(|t| t.as_str().and_then(|n| n.parse().ok()).or_else(|| t.as_u64()))
                    .unwrap_or(0),
            }),
            _ => return Err(DbError::Corruption("incomplete manifest Raft checkpoint".into())),
        };
        let flushed_lsn = v.get("flushed_lsn").and_then(|x| x.as_u64()).unwrap_or(0);
        let next_segment_id = v
            .get("next_segment_id")
            .and_then(|x| x.as_u64())
            .unwrap_or(1);
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0);
        let writer_id = v
            .get("writer_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let owner_id = match v.get("owner_id") {
            None => None,
            Some(JsonValue::String(owner)) if owner == &writer_id => None,
            Some(JsonValue::String(owner)) => Some(owner.clone()),
            _ => return Err(DbError::Corruption("invalid manifest owner_id".into())),
        };
        let commit_nonce = v
            .get("commit_nonce")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let segs_arr = v
            .get("segments")
            .and_then(|x| x.as_array())
            .ok_or_else(|| DbError::Corruption("manifest missing segments array".into()))?;
        let mut segments = Vec::with_capacity(segs_arr.len());
        for sv in segs_arr {
            segments.push(ManifestSegmentEntry::from_json(sv)?);
        }
        let mut segment_list_refs = Vec::new();
        if let Some(parr) = v.get("segment_list_refs").and_then(|x| x.as_array()) {
            for pv in parr {
                if let Some(k) = pv.as_str() {
                    segment_list_refs.push(k.to_string());
                }
            }
        }
        let mut eval_ssts = Vec::new();
        if let Some(earr) = v.get("eval_ssts").and_then(|x| x.as_array()) {
            for ev in earr {
                eval_ssts.push(ManifestEvalSstEntry::from_json(ev)?);
            }
        }
        let mut retired_segments = Vec::new();
        if let Some(rarr) = v.get("retired_segments").and_then(|x| x.as_array()) {
            for rv in rarr {
                retired_segments.push(RetiredSegmentEntry::from_json(rv)?);
            }
        }
        let catalog_v3_root_key = v
            .get("catalog_v3_root_key")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let custom_tables_manifest_key = v
            .get("custom_tables_manifest_key")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let span_dedup_needed = v.get("span_dedup_needed").and_then(|x| x.as_bool());
        Ok(Self {
            epoch,
            parent_epoch,
            raft_checkpoint,
            flushed_lsn,
            next_segment_id,
            created_ns,
            writer_id,
            owner_id,
            commit_nonce,
            segments,
            segment_list_refs,
            eval_ssts,
            retired_segments,
            catalog_v3_root_key,
            custom_tables_manifest_key,
            span_dedup_needed,
        })
    }
}

/// Manages versioned manifests under `{prefix}/manifests/v{epoch:016}.json` using S3 conditional CAS
/// plus an O(1) `{prefix}/manifests/_latest` hint pointer with forward `HEAD` probing!
pub struct ManifestCatalog {
    /// Pending writer checkpoint and whether custom tables still need to be published.
    pub(crate) raft_publish: Option<(RaftCheckpoint, bool)>,
    /// Writer-reported span deduplication status for the segments appended in the next commit.
    pub(crate) span_dedup_needed: Option<bool>,
    store: Arc<dyn ObjectStore>,
    prefix: String,
    key_ring: Option<KeyRing>,
    reader_grace_ns: u64,
}

impl ManifestCatalog {
    pub fn new(store: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Self {
        let clean = prefix.into().trim_matches('/').to_string();
        Self {
            raft_publish: None,
            span_dedup_needed: None,
            store,
            prefix: if clean.is_empty() {
                "trajectdb".into()
            } else {
                clean
            },
            key_ring: None,
            reader_grace_ns: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so `prune_manifests()` can safely decrypt surviving
    /// `CATV3` root manifests when collecting live `CATL3` leaf references (otherwise fails closed!).
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.key_ring = key_ring;
        self
    }

    /// Configure a minimum reader grace window (in nanoseconds) enforced by `prune_manifests()`
    /// so active stateless readers reading recent epochs never encounter 404s on `CATV3`/`CATL3`
    /// or `custom_tables` manifests.
    pub fn with_reader_grace_ns(mut self, grace_ns: u64) -> Self {
        self.reader_grace_ns = grace_ns;
        self
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn manifest_key(&self, epoch: u64) -> String {
        format!("{}/manifests/v{epoch:016}.json", self.prefix)
    }

    pub fn latest_hint_key(&self) -> String {
        format!("{}/manifests/_latest", self.prefix)
    }

    /// Monotonic pruned-epoch floor key (`{prefix}/manifests/_floor`): prevents a heavily stalled
    /// writer from committing into an already-pruned historical epoch slot (even when `min_age_ns == 0`).
    pub fn floor_hint_key(&self) -> String {
        format!("{}/manifests/_floor", self.prefix)
    }

    pub fn segment_key(&self, segment_id: u64) -> String {
        let nonce = SpanId::new_random().to_hex();
        format!("{}/segments/seg_{segment_id:08}_{nonce}.tseg", self.prefix)
    }

    /// O(1) discovery of the highest committed manifest epoch:
    /// 1. Reads `{prefix}/manifests/_latest` hint and probes `epoch+1, epoch+2, ...` via cheap `HEAD`
    ///    (`exists`) until the first miss (zero unbounded S3 `LIST` scans!).
    /// 2. Falls back to `store.list` ONLY when `_latest` hint is absent or stale beyond probe window.
    pub fn load_latest(&self) -> Result<Option<ObjectStoreManifest>> {
        let floor_epoch = self
            .store
            .get(&self.floor_hint_key())
            .ok()
            .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u64>().ok()))
            .unwrap_or(0);
        let hint_key = self.latest_hint_key();
        if let Ok(hint_bytes) = self.store.get(&hint_key)
            && let Ok(s) = std::str::from_utf8(&hint_bytes)
            && let Ok(hint_epoch) = s.trim().parse::<u64>()
            && hint_epoch >= 1
            && hint_epoch > floor_epoch
        {
            let mut best = hint_epoch;
            if self.store.exists(&self.manifest_key(best))? {
                // True exponential + binary forward probe (O(log gap) HEADs — zero O(N) S3 LIST!)
                let mut step = 1u64;
                while self.store.exists(&self.manifest_key(best + step))? {
                    best += step;
                    step = step.saturating_mul(2);
                }
                // Binary search within (best, best + step)
                let mut lo = best;
                let mut hi = best + step;
                while lo + 1 < hi {
                    let mid = lo + (hi - lo) / 2;
                    if self.store.exists(&self.manifest_key(mid))? {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                best = lo;
                let key = self.manifest_key(best);
                let bytes = self.store.get(&key)?;
                let manifest = ObjectStoreManifest::from_json_bytes(&bytes)?;
                if manifest.epoch != best {
                    return Err(DbError::Corruption(format!(
                        "manifest epoch mismatch: key '{key}' implies {best}, payload says {}",
                        manifest.epoch
                    )));
                }
                if best > hint_epoch {
                    self.advance_latest_hint_monotonic(best);
                }
                return Ok(Some(manifest));
            }
        }

        // Cold-start / pruned-hint / legacy bucket fallback: discover via LIST and seed `_latest` hint!
        let dir_prefix = format!("{}/manifests/", self.prefix);
        let keys = self.store.list(&dir_prefix)?;
        let mut best: Option<(u64, String)> = None;
        for k in keys {
            if let Some(ep) = parse_manifest_epoch(&k)
                && best.as_ref().is_none_or(|(b, _)| ep > *b)
            {
                best = Some((ep, k));
            }
        }
        let Some((expected_epoch, key)) = best else {
            return Ok(None);
        };
        let bytes = self.store.get(&key)?;
        let manifest = ObjectStoreManifest::from_json_bytes(&bytes)?;
        if manifest.epoch != expected_epoch {
            return Err(DbError::Corruption(format!(
                "manifest epoch mismatch: key '{key}' implies {expected_epoch}, payload says {}",
                manifest.epoch
            )));
        }
        self.advance_latest_hint_monotonic(expected_epoch);
        Ok(Some(manifest))
    }

    fn advance_latest_hint_monotonic(&self, epoch: u64) {
        let hint_key = self.latest_hint_key();
        let cur_latest = self
            .store
            .get(&hint_key)
            .ok()
            .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u64>().ok()))
            .unwrap_or(0);
        if epoch > cur_latest {
            let _ = self.store.put(&hint_key, epoch.to_string().as_bytes());
        }
    }

    /// Prune historical `v{epoch}.json` manifests beyond the most recent `keep_last_n`
    /// whose `created_ns + effective_grace_ns <= now_ns`, AND safely garbage-collect expired
    /// unreferenced `part_{epoch}_{nonce}.json`, `CATV3`/`CATL3`, and `custom_tables` manifest
    /// files while STRICTLY protecting every object referenced by ANY surviving manifest (or
    /// within the configurable reader grace window) so active stateless readers NEVER hit 404s!
    ///
    /// Persists `_floor = oldest_surviving_epoch - 1` STRICTLY BEFORE deleting any `v*.json` file
    /// so stalled writers can never race into a pruned epoch slot.
    pub fn prune_manifests(&self, keep_last_n: usize, min_age_ns: u64) -> Result<usize> {
        let keep_last_n = keep_last_n.max(1);
        let effective_min_age_ns = min_age_ns.max(self.reader_grace_ns);
        let dir_prefix = format!("{}/manifests/", self.prefix);
        let keys = self.store.list(&dir_prefix)?;
        let mut epochs: Vec<(u64, String)> = Vec::new();
        let mut part_keys: Vec<(u64, String)> = Vec::new();
        for k in keys {
            if let Some(ep) = parse_manifest_epoch(&k) {
                epochs.push((ep, k));
            } else if let Some(pep) = parse_part_epoch(&k) {
                part_keys.push((pep, k));
            }
        }
        epochs.sort_by_key(|(ep, _)| *ep);
        let now_ns = now_unix_nanos();
        let cutoff = epochs.len().saturating_sub(keep_last_n);
        let mut pruned = 0usize;
        let mut live_refs: HashSet<String> = HashSet::new();
        let mut live_catv3_roots: HashSet<String> = HashSet::new();
        let mut live_custom_manifests: HashSet<String> = HashSet::new();
        let mut oldest_surviving_epoch: Option<u64> = None;
        let mut all_surviving_loaded = true;
        let mut to_delete_manifests: Vec<(u64, String)> = Vec::new();

        // Pass 1: Determine surviving set and candidates WITHOUT deleting any `v*.json` files yet!
        for (idx, (ep, key)) in epochs.iter().enumerate() {
            let loaded_manifest = self
                .store
                .get(key)
                .ok()
                .and_then(|bytes| ObjectStoreManifest::from_json_bytes(&bytes).ok());
            let should_delete = idx < cutoff
                && match (&loaded_manifest, effective_min_age_ns) {
                    (_, 0) => true,
                    (Some(m), _) => m.created_ns.saturating_add(effective_min_age_ns) <= now_ns,
                    (None, _) => false,
                };
            if should_delete {
                to_delete_manifests.push((*ep, key.clone()));
            } else {
                oldest_surviving_epoch = Some(match oldest_surviving_epoch {
                    Some(cur) => cur.min(*ep),
                    None => *ep,
                });
                if let Some(m) = loaded_manifest {
                    for r in m.segment_list_refs {
                        live_refs.insert(r);
                    }
                    if let Some(cat_root) = m.catalog_v3_root_key {
                        live_catv3_roots.insert(cat_root);
                    }
                    if let Some(ct_key) = m.custom_tables_manifest_key {
                        live_custom_manifests.insert(ct_key);
                    }
                } else {
                    all_surviving_loaded = false;
                }
            }
        }

        // Persist monotonic `_floor = oldest_surviving_epoch - 1` STRICTLY BEFORE deleting ANY
        // `v*.json` files so stalled writers targeting pruned epochs are immediately rejected!
        if !to_delete_manifests.is_empty()
            && let Some(oldest_ep) = oldest_surviving_epoch
        {
            let prev_floor = self
                .store
                .get(&self.floor_hint_key())
                .ok()
                .and_then(|b| std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u64>().ok()))
                .unwrap_or(0);
            let new_floor = prev_floor.max(oldest_ep.saturating_sub(1));
            if new_floor > prev_floor {
                self.store
                    .put(&self.floor_hint_key(), new_floor.to_string().as_bytes())?;
            }
        }

        // Pass 2: Now that `_floor` is durable, delete pruned `v*.json` manifests.
        for (_ep, key) in to_delete_manifests {
            if self.store.delete(&key).is_ok() {
                pruned += 1;
            }
        }

        // Iceberg-safe orphan partition, CatalogV3 (`CATV3`/`CATL3`), and `custom_tables` GC:
        // Only delete unreferenced artifacts when:
        // 1. ALL surviving manifests loaded cleanly (so live reference sets are 100% complete), AND
        // 2. Artifact epoch `< oldest_surviving_epoch` (in-flight writers & active readers safe!).
        if all_surviving_loaded
            && let Some(oldest_ep) = oldest_surviving_epoch
        {
            for (pep, pk) in part_keys {
                if pep < oldest_ep && !live_refs.contains(&pk) && self.store.delete(&pk).is_ok() {
                    pruned += 1;
                }
            }

            // Protect every `CATV3` root referenced by surviving manifests OR `_latest` OR `>= oldest_ep`,
            // AND inspect EVERY surviving `CATV3` root to build the complete live `CATL3` leaf set
            // (because incremental `CatalogV3` reuses immutable prior-epoch `CATL3` leaves!).
            let cat_prefix = format!("{}/catalog_v3/", self.prefix);
            if let Ok(cat_keys) = self.store.list(&cat_prefix)
                && !cat_keys.is_empty()
            {
                let mut surviving_cat_roots: HashSet<String> = live_catv3_roots.clone();
                if let Ok(hb) = self.store.get(&CatalogV3::latest_hint_key(&self.prefix))
                    && let Ok(hs) = std::str::from_utf8(&hb)
                {
                    let trimmed = hs.trim();
                    if CatalogV3::parse_root_epoch_from_key(trimmed).is_some() {
                        surviving_cat_roots.insert(trimmed.to_string());
                    } else if let Ok(ep) = trimmed.parse::<u64>() {
                        surviving_cat_roots
                            .insert(CatalogV3::root_key_for_epoch(&self.prefix, ep));
                    }
                }

                let mut root_candidates: Vec<(u64, String)> = Vec::new();
                let mut leaf_candidates: Vec<(u64, String)> = Vec::new();
                for k in cat_keys {
                    if let Some(ep) = CatalogV3::parse_root_epoch_from_key(&k) {
                        if ep >= oldest_ep || surviving_cat_roots.contains(&k) {
                            surviving_cat_roots.insert(k);
                        } else {
                            root_candidates.push((ep, k));
                        }
                    } else if let Some(lep) = CatalogV3::parse_leaf_epoch_from_key(&k) {
                        leaf_candidates.push((lep, k));
                    }
                }

                // Collect every `CATL3` leaf key referenced by ANY surviving `CATV3` root.
                // Fail CLOSED if any surviving `CATV3` root cannot be read/decrypted (e.g. KMS
                // encrypted without KeyRing): never delete ANY `CATL3` leaf in that case!
                let mut live_catl3_leaves: HashSet<String> = HashSet::new();
                let mut all_surviving_cat_roots_loaded = true;
                for rk in &surviving_cat_roots {
                    match self
                        .store
                        .get(rk)
                        .and_then(|b| CatalogV3::deserialize_root_manifest(&b, self.key_ring.as_ref()))
                    {
                        Ok(root) => {
                            for sb in root.super_blocks {
                                live_catl3_leaves.insert(sb.leaf_object_key);
                            }
                        }
                        Err(_) => {
                            all_surviving_cat_roots_loaded = false;
                            break;
                        }
                    }
                }

                for (ep, rk) in root_candidates {
                    if ep < oldest_ep
                        && !surviving_cat_roots.contains(&rk)
                        && self.store.delete(&rk).is_ok()
                    {
                        pruned += 1;
                    }
                }
                if all_surviving_cat_roots_loaded {
                    for (lep, lk) in leaf_candidates {
                        if lep < oldest_ep
                            && !live_catl3_leaves.contains(&lk)
                            && self.store.delete(&lk).is_ok()
                        {
                            pruned += 1;
                        }
                    }
                }
            }

            // Protect every `custom_tables` manifest referenced by ANY surviving manifest,
            // by `custom_tables/_latest`, OR with epoch >= oldest_ep.
            let ct_prefix = format!("{}/custom_tables/", self.prefix);
            let ct_latest_key = format!("{}/custom_tables/_latest", self.prefix);
            let mut ct_latest_ok = true;
            match self.store.get(&ct_latest_key) {
                Ok(bytes) => {
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        let target = text.trim();
                        if !target.is_empty() {
                            live_custom_manifests.insert(target.to_string());
                        }
                    } else {
                        ct_latest_ok = false;
                    }
                }
                Err(DbError::NotFound(_)) => {}
                Err(_) => {
                    if self.store.exists(&ct_latest_key).unwrap_or(true) {
                        ct_latest_ok = false;
                    }
                }
            }
            if ct_latest_ok
                && let Ok(ct_keys) = self.store.list(&ct_prefix)
            {
                for ck in ct_keys {
                    if ck == ct_latest_key || live_custom_manifests.contains(&ck) {
                        continue;
                    }
                    if let Some(ct_ep) = parse_custom_tables_manifest_epoch(&ck)
                        && ct_ep < oldest_ep
                        && self.store.delete(&ck).is_ok()
                    {
                        pruned += 1;
                    }
                }
            }
        }
        Ok(pruned)
    }

    /// Atomically commit `manifest` at `manifest.epoch` using conditional `put_if_none_match`.
    /// On HTTP 412 OR ambiguous transport/5xx error (lost response!), reads back `manifest_key(epoch)`
    /// and verifies `commit_nonce` so a lost response is NEVER misclassified as a lost race!
    /// Refuses stale epochs at or below `_floor` or `_latest` so a stalled writer can NEVER commit
    /// into an already-pruned or already-committed epoch slot.
    pub fn try_commit(&self, manifest: &ObjectStoreManifest) -> Result<bool> {
        if manifest.epoch == 0 {
            return Err(DbError::InvalidArgument(
                "manifest epoch must be >= 1".into(),
            ));
        }
        // Guard against stalled writers reusing an already-pruned or superseded epoch slot!
        if let Ok(b) = self.store.get(&self.floor_hint_key())
            && let Ok(s) = std::str::from_utf8(&b)
            && let Ok(floor_ep) = s.trim().parse::<u64>()
            && manifest.epoch <= floor_ep
        {
            return Ok(false);
        }
        if let Ok(b) = self.store.get(&self.latest_hint_key())
            && let Ok(s) = std::str::from_utf8(&b)
            && let Ok(latest_ep) = s.trim().parse::<u64>()
            && manifest.epoch <= latest_ep
        {
            return Ok(false);
        }
        let key = self.manifest_key(manifest.epoch);
        let bytes = manifest.to_json_bytes();
        let committed = match self.store.put_if_none_match(&key, &bytes) {
            Ok(true) => true,
            Ok(false) => {
                // Verify whether OUR commit_nonce actually landed (e.g., proxy/retry ambiguity)
                !manifest.commit_nonce.is_empty()
                    && self
                        .store
                        .get(&key)
                        .ok()
                        .and_then(|b| ObjectStoreManifest::from_json_bytes(&b).ok())
                        .is_some_and(|existing| existing.commit_nonce == manifest.commit_nonce)
            }
            Err(e) => {
                // Ambiguous transport/5xx error: read back key to determine exact outcome!
                if !manifest.commit_nonce.is_empty()
                    && let Ok(existing_bytes) = self.store.get(&key)
                    && let Ok(existing) = ObjectStoreManifest::from_json_bytes(&existing_bytes)
                {
                    existing.commit_nonce == manifest.commit_nonce
                } else {
                    return Err(e);
                }
            }
        };
        if committed {
            // Never regress `_latest` if a concurrent higher epoch already updated it!
            self.advance_latest_hint_monotonic(manifest.epoch);
        }
        Ok(committed)
    }

    /// Atomically append newly uploaded remote segments using a CAS retry loop.
    pub fn append_segments_cas(
        &self,
        writer_id: &str,
        new_segments: &[ManifestSegmentEntry],
        flushed_lsn: u64,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        self.append_entries_cas(writer_id, new_segments, &[], flushed_lsn, max_retries)
    }

    /// Freeze inline segments into an immutable sub-manifest partition object if inline length exceeds limit.
    fn maybe_partition_segments(
        &self,
        next_epoch: u64,
        mut segments: Vec<ManifestSegmentEntry>,
        mut refs: Vec<String>,
    ) -> Result<(Vec<ManifestSegmentEntry>, Vec<String>)> {
        if segments.len() > INLINE_MANIFEST_SEGMENTS_LIMIT {
            let nonce = SpanId::new_random().to_hex();
            let part_key = format!(
                "{}/manifests/part_{next_epoch:016}_{nonce}.json",
                self.prefix
            );
            let bytes = JsonValue::Array(segments.iter().map(|s| s.to_json()).collect())
                .to_canonical_string()
                .into_bytes();
            self.store.put(&part_key, &bytes)?;
            refs.push(part_key);
            segments.clear();
        }
        Ok((segments, refs))
    }

    /// Atomically append newly uploaded remote `.tseg` segments AND Eval LSM `.tsst` entries via CAS.
    pub fn append_entries_cas(
        &self,
        writer_id: &str,
        new_segments: &[ManifestSegmentEntry],
        new_eval_ssts: &[ManifestEvalSstEntry],
        flushed_lsn: u64,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        self.append_entries_cas_with_catalog_v3(
            writer_id,
            new_segments,
            &[],
            new_eval_ssts,
            flushed_lsn,
            self.key_ring.clone(),
            max_retries,
        )
    }

    /// Atomically append newly uploaded remote `.tseg` segments, Eval LSM `.tsst` entries, AND an
    /// incrementally published `CatalogV3` root (`catalog_v3_root_key`) via CAS!
    #[allow(clippy::too_many_arguments)]
    pub fn append_entries_cas_with_catalog_v3(
        &self,
        writer_id: &str,
        new_segments: &[ManifestSegmentEntry],
        new_catalog_inputs: &[SegmentCatalogInput],
        new_eval_ssts: &[ManifestEvalSstEntry],
        flushed_lsn: u64,
        key_ring: Option<KeyRing>,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        let empty_removed: HashSet<String> = HashSet::new();
        for _attempt in 0..max_retries.max(1) {
            let base = self
                .load_latest()?
                .unwrap_or_else(|| ObjectStoreManifest::empty(writer_id));
            if let Some(prev) = base.raft_checkpoint {
                prev.validate_successor(self.raft_publish.map(|(cp, _)| cp))?;
            }
            // With custom tables the final CAS publishes the checkpoint, not the intermediate
            // columnar manifest. A no-data flush can still tag an existing prefix on upgrade.
            let raft_checkpoint = match self.raft_publish {
                Some((cp, false)) if base.custom_tables_manifest_key.is_none() => Some(cp),
                _ => base.raft_checkpoint,
            };
            if self.raft_publish.is_some()
                && new_segments.is_empty()
                && new_eval_ssts.is_empty()
                && raft_checkpoint == base.raft_checkpoint
            {
                return Ok(base);
            }
            let next_epoch = base.epoch + 1;
            let mut merged = base.segments.clone();
            let existing_keys: HashSet<&str> =
                base.segments.iter().map(|s| s.object_key.as_str()).collect();
            let mut next_seg_id = base.next_segment_id;
            let mut max_lsn = base.flushed_lsn.max(flushed_lsn);
            for ns in new_segments {
                if !existing_keys.contains(ns.object_key.as_str()) {
                    merged.push(ns.clone());
                }
                next_seg_id = next_seg_id.max(ns.segment_id + 1);
                max_lsn = max_lsn.max(ns.max_lsn);
            }
            let (inline_segs, seg_refs) = self.maybe_partition_segments(
                next_epoch,
                merged,
                base.segment_list_refs.clone(),
            )?;
            let mut merged_eval = base.eval_ssts.clone();
            let existing_eval_keys: HashSet<&str> =
                base.eval_ssts.iter().map(|s| s.object_key.as_str()).collect();
            for es in new_eval_ssts {
                if !existing_eval_keys.contains(es.object_key.as_str()) {
                    merged_eval.push(es.clone());
                }
            }

            // Incrementally publish `CatalogV3` epoch reusing unchanged prior super-block leaves,
            // tagged with a fresh random 64-bit commit nonce so concurrent CAS losers NEVER
            // overwrite the winning writer's `CATV3` root or `CATL3` leaves!
            let mut published_catv3: Option<(CatalogV3, u64)> = None;
            let catalog_v3_root_key = if !new_catalog_inputs.is_empty() || !new_segments.is_empty() {
                let prior_cat = match base.catalog_v3_root_key.as_deref() {
                    Some(rk) => Some(CatalogV3::open(
                        self.store.clone(),
                        rk,
                        key_ring.clone(),
                        DEFAULT_MAX_CACHED_LEAVES,
                    )?),
                    None => None,
                };
                let mut inputs_to_add: Vec<SegmentCatalogInput> = Vec::new();
                if prior_cat.is_none() {
                    // Seed pre-existing segments from `base` so the new `CatalogV3` covers 100%
                    // of live segments on first upgrade from a pre-CatalogV3 manifest!
                    let new_key_set: HashSet<&str> = new_catalog_inputs
                        .iter()
                        .map(|c| c.object_key.as_str())
                        .chain(new_segments.iter().map(|s| s.object_key.as_str()))
                        .collect();
                    let base_all = base.all_segments(self.store.as_ref())?;
                    for seg in base_all {
                        if !new_key_set.contains(seg.object_key.as_str()) {
                            inputs_to_add.push(manifest_entry_to_catalog_input(&seg));
                        }
                    }
                }
                if !new_catalog_inputs.is_empty() {
                    inputs_to_add.extend(new_catalog_inputs.iter().cloned());
                } else {
                    for ns in new_segments {
                        inputs_to_add.push(manifest_entry_to_catalog_input(ns));
                    }
                }
                let cat_nonce = CatalogV3::generate_commit_nonce();
                let published = CatalogV3::append_or_rebuild_epoch_with_nonce(
                    self.store.clone(),
                    &self.prefix,
                    next_epoch,
                    cat_nonce,
                    prior_cat.as_ref(),
                    &inputs_to_add,
                    &empty_removed,
                    key_ring.clone(),
                    DEFAULT_MAX_CACHED_LEAVES,
                    false,
                )?;
                let rk = published.root_key().to_string();
                published_catv3 = Some((published, cat_nonce));
                Some(rk)
            } else {
                base.catalog_v3_root_key.clone()
            };

            let span_dedup_needed = base.merge_span_dedup_needed(self.span_dedup_needed);
            let next = ObjectStoreManifest {
                epoch: next_epoch,
                parent_epoch: base.epoch,
                raft_checkpoint,
                flushed_lsn: max_lsn,
                next_segment_id: next_seg_id,
                created_ns: now_unix_nanos(),
                writer_id: writer_id.to_string(),
                owner_id: None,
                commit_nonce: SpanId::new_random().to_hex(),
                segments: inline_segs,
                segment_list_refs: seg_refs,
                eval_ssts: merged_eval,
                retired_segments: base.retired_segments,
                catalog_v3_root_key,
                custom_tables_manifest_key: base.custom_tables_manifest_key,
                span_dedup_needed,
            };
            if self.try_commit(&next)? {
                if let Some((ref cat, _)) = published_catv3 {
                    CatalogV3::publish_latest_hint(
                        self.store.as_ref(),
                        &self.prefix,
                        next_epoch,
                        cat.root_key(),
                    );
                }
                return Ok(next);
            }
            if let Some((ref cat, cat_nonce)) = published_catv3 {
                cat.delete_attempt_artifacts(next_epoch, cat_nonce);
            }
        }
        Err(DbError::Storage(format!(
            "manifest CAS append exceeded {max_retries} retries due to contention"
        )))
    }

    /// Atomically replace/retire `remove_keys` in the latest `ObjectStoreManifest` (handling both
    /// inline `segments` and Iceberg `segment_list_refs` partitions) and add `add_segments` via
    /// conditional CAS, recording retired keys in `retired_segments`.
    ///
    /// Preserves the base manifest's `writer_id` when `writer_id_override` is `None` or empty so
    /// single-writer WAL prefix isolation remains intact across GDPR rewrites.
    pub fn replace_segments_cas(
        &self,
        writer_id_override: Option<&str>,
        remove_keys: &[String],
        add_segments: &[ManifestSegmentEntry],
        flushed_lsn: u64,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        self.replace_segments_cas_with_catalog_v3(
            writer_id_override,
            remove_keys,
            add_segments,
            &[],
            flushed_lsn,
            max_retries,
        )
    }

    /// Same as [`Self::replace_segments_cas`], accepting optional hydrated [`SegmentCatalogInput`]
    /// descriptors for rewritten segments and atomically updating `CatalogV3` (retiring removed
    /// `.tseg` keys and adding rewritten `.tseg` keys with a fresh random commit nonce!).
    #[allow(clippy::too_many_arguments)]
    pub fn replace_segments_cas_with_catalog_v3(
        &self,
        writer_id_override: Option<&str>,
        remove_keys: &[String],
        add_segments: &[ManifestSegmentEntry],
        add_catalog_inputs: &[SegmentCatalogInput],
        flushed_lsn: u64,
        max_retries: usize,
    ) -> Result<ObjectStoreManifest> {
        let remove_set: HashSet<&str> = remove_keys.iter().map(|s| s.as_str()).collect();
        let remove_set_owned: HashSet<String> = remove_keys.iter().cloned().collect();
        for _attempt in 0..max_retries.max(1) {
            let Some(base) = self.load_latest()? else {
                return Err(DbError::NotFound(format!(
                    "ObjectStoreManifest not found under prefix '{}'",
                    self.prefix
                )));
            };
            let next_epoch = base.epoch + 1;
            let now_ns = now_unix_nanos();
            let mut kept_part_refs: Vec<String> = Vec::with_capacity(base.segment_list_refs.len());
            let mut inline_candidates: Vec<ManifestSegmentEntry> = Vec::new();
            for part_key in &base.segment_list_refs {
                let raw = self.store.get(part_key)?;
                let part_segs = parse_segment_list_bytes(&raw)?;
                let touched = part_segs
                    .iter()
                    .any(|s| remove_set.contains(s.object_key.as_str()));
                if !touched {
                    kept_part_refs.push(part_key.clone());
                } else {
                    for s in part_segs {
                        if !remove_set.contains(s.object_key.as_str()) {
                            inline_candidates.push(s);
                        }
                    }
                }
            }
            for s in base.segments {
                if !remove_set.contains(s.object_key.as_str()) {
                    inline_candidates.push(s);
                }
            }
            let existing_keys: HashSet<String> = inline_candidates
                .iter()
                .map(|s| s.object_key.clone())
                .collect();
            let mut next_seg_id = base.next_segment_id;
            let mut max_lsn = base.flushed_lsn.max(flushed_lsn);
            for ns in add_segments {
                if !existing_keys.contains(&ns.object_key) {
                    inline_candidates.push(ns.clone());
                }
                next_seg_id = next_seg_id.max(ns.segment_id + 1);
                max_lsn = max_lsn.max(ns.max_lsn);
            }
            let (inline_segs, seg_refs) =
                self.maybe_partition_segments(next_epoch, inline_candidates, kept_part_refs)?;
            let mut next_retired = base.retired_segments;
            let existing_retired: HashSet<String> =
                next_retired.iter().map(|r| r.object_key.clone()).collect();
            for rk in remove_keys {
                if !existing_retired.contains(rk) {
                    next_retired.push(RetiredSegmentEntry {
                        object_key: rk.clone(),
                        retired_at_ns: now_ns,
                        retired_at_epoch: next_epoch,
                    });
                }
            }

            // Keep `CatalogV3` strictly synchronized across GDPR/rewrite segment replacements!
            let mut published_catv3: Option<(CatalogV3, u64)> = None;
            let catalog_v3_root_key = if let Some(ref prior_rk) = base.catalog_v3_root_key {
                let prior_cat = CatalogV3::open(
                    self.store.clone(),
                    prior_rk,
                    self.key_ring.clone(),
                    DEFAULT_MAX_CACHED_LEAVES,
                )?;
                let inputs_to_add: Vec<SegmentCatalogInput> = if !add_catalog_inputs.is_empty() {
                    add_catalog_inputs.to_vec()
                } else {
                    add_segments
                        .iter()
                        .map(manifest_entry_to_catalog_input)
                        .collect()
                };
                let cat_nonce = CatalogV3::generate_commit_nonce();
                let published = CatalogV3::append_or_rebuild_epoch_with_nonce(
                    self.store.clone(),
                    &self.prefix,
                    next_epoch,
                    cat_nonce,
                    Some(&prior_cat),
                    &inputs_to_add,
                    &remove_set_owned,
                    self.key_ring.clone(),
                    DEFAULT_MAX_CACHED_LEAVES,
                    false,
                )?;
                let rk = published.root_key().to_string();
                published_catv3 = Some((published, cat_nonce));
                Some(rk)
            } else {
                None
            };

            let writer_id = writer_id_override
                .filter(|w| !w.is_empty())
                .unwrap_or(&base.writer_id)
                .to_string();
            let next = ObjectStoreManifest {
                epoch: next_epoch,
                parent_epoch: base.epoch,
                raft_checkpoint: base.raft_checkpoint,
                flushed_lsn: max_lsn,
                next_segment_id: next_seg_id,
                created_ns: now_ns,
                writer_id,
                owner_id: if writer_id_override.is_some_and(|id| !id.is_empty()) {
                    None
                } else {
                    base.owner_id.clone()
                },
                commit_nonce: SpanId::new_random().to_hex(),
                segments: inline_segs,
                segment_list_refs: seg_refs,
                eval_ssts: base.eval_ssts,
                retired_segments: next_retired,
                catalog_v3_root_key,
                custom_tables_manifest_key: base.custom_tables_manifest_key,
                span_dedup_needed: base.span_dedup_needed,
            };
            if self.try_commit(&next)? {
                if let Some((ref cat, _)) = published_catv3 {
                    CatalogV3::publish_latest_hint(
                        self.store.as_ref(),
                        &self.prefix,
                        next_epoch,
                        cat.root_key(),
                    );
                }
                return Ok(next);
            }
            if let Some((ref cat, cat_nonce)) = published_catv3 {
                cat.delete_attempt_artifacts(next_epoch, cat_nonce);
            }
        }
        Err(DbError::Storage(format!(
            "manifest CAS replace_segments exceeded {max_retries} retries due to contention"
        )))
    }
}

fn parse_segment_list_bytes(raw: &[u8]) -> Result<Vec<ManifestSegmentEntry>> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| DbError::Corruption(format!("manifest partition utf8: {e}")))?;
    let v = json::parse(text)?;
    let arr = v
        .as_array()
        .ok_or_else(|| DbError::Corruption("manifest partition must be JSON array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(ManifestSegmentEntry::from_json(item)?);
    }
    Ok(out)
}

fn parse_part_epoch(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let rest = fname.strip_prefix("part_")?.strip_suffix(".json")?;
    let epoch_str = rest.split('_').next()?;
    epoch_str.parse::<u64>().ok()
}

fn parse_manifest_epoch(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let inner = fname.strip_prefix('v')?.strip_suffix(".json")?;
    inner.parse::<u64>().ok()
}

fn parse_custom_tables_manifest_epoch(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let stem = fname.strip_suffix(".json")?;
    if let Some(ep) = stem.strip_prefix("manifest_e").or_else(|| stem.strip_prefix("v")) {
        return ep.split('_').next()?.parse::<u64>().ok();
    }
    None
}

fn manifest_entry_to_catalog_input(seg: &ManifestSegmentEntry) -> SegmentCatalogInput {
    SegmentCatalogInput {
        segment_id: seg.segment_id,
        object_key: seg.object_key.clone(),
        min_start_ns: seg.min_start_ns,
        max_start_ns: seg.max_start_ns,
        row_count: seg.row_count,
        byte_size: seg.file_size_bytes,
        tenants: Vec::new(),
        projects: Vec::new(),
        models: Vec::new(),
        trace_ids: Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct CompactionReport {
    pub committed: bool,
    pub cas_conflict: bool,
    pub base_epoch: u64,
    pub new_epoch: Option<u64>,
    pub input_segments: usize,
    pub compacted_rows: usize,
    pub output_key: Option<String>,
    pub retired_keys: Vec<String>,
}

/// Handle to a running continuous stateless compaction + deferred GC + manifest pruning daemon.
pub struct CompactorDaemonHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CompactorDaemonHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn join(mut self) {
        self.stop();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CompactorDaemonHandle {
    fn drop(&mut self) {
        self.stop();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Maximum entries held in the compaction sliding dedup window (`~16 MiB` hard ceiling
/// regardless of total compaction row count at petabyte scale).
const DEFAULT_DEDUP_WINDOW_CAP: usize = 262_144;

/// Callback returning `true` when immutable segment `segment_id` is pinned by an active
/// Copy-on-Write branch and MUST NOT be compacted away or deleted by garbage collection.
pub type SegmentPinChecker = Arc<dyn Fn(u64) -> bool + Send + Sync>;

/// Parse a numeric `segment_id` from a canonical remote segment key (`.../seg_00000007_nonce.tseg`
/// or `.../seg_00000007.tseg` or `.../seg_00000007.ctseg`).
fn parse_segment_id_from_key(object_key: &str) -> Option<u64> {
    let fname = object_key.rsplit('/').next().unwrap_or(object_key);
    let rest = fname.strip_prefix("seg_")?;
    let digits_end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits_end == 0 {
        return None;
    }
    rest[..digits_end].parse::<u64>().ok()
}

/// Independent stateless distributed compaction worker operating purely over `ObjectStore` + scratch dir.
pub struct StatelessCompactor {
    pub worker_id: String,
    store: Arc<dyn ObjectStore>,
    catalog: ManifestCatalog,
    scratch_dir: PathBuf,
    key_ring: Option<KeyRing>,
    pub target_segment_rows: u64,
    /// Time bucket width (nanoseconds) for zonemap-preserving tiered compaction (default 1 hour).
    pub time_bucket_ns: u64,
    /// Hard upper bound on sliding dedup window entries (consecutive duplicates are always caught in O(1)).
    dedup_window_cap: usize,
    /// Optional CoW branch GC pin guard preventing deletion of immutable segments pinned by live branches.
    segment_pin_checker: Option<SegmentPinChecker>,
}

/// Shared per-prefix runtime health and error counters updated by a compactor daemon worker.
pub struct CompactorPrefixHealth {
    pub prefix: String,
    pub compact_errors_total: AtomicU64,
    pub gc_errors_total: AtomicU64,
    pub prune_errors_total: AtomicU64,
    pub stateless_maintain_errors_total: AtomicU64,
    pub consecutive_failures: AtomicU64,
    pub last_success_unix_secs: AtomicU64,
    /// Unix time at which health tracking for this prefix started. It is the stall baseline
    /// until the first error-free cycle finishes.
    pub started_unix_secs: AtomicU64,
    /// Daemon cycles finished for this prefix, with or without errors. A worker stuck inside
    /// a store call stops advancing it.
    pub cycles_total: AtomicU64,
    pub worker_exited: AtomicBool,
    pub last_error: std::sync::Mutex<Option<String>>,
}

/// Consecutive failed cycles after which a compactor prefix reports not ready.
pub const COMPACTOR_MAX_CONSECUTIVE_FAILURES: u64 = 3;
/// Default number of daemon intervals without an error-free cycle before a prefix is stalled.
pub const COMPACTOR_STALL_INTERVALS: u64 = 10;
/// Floor for the default stall window, so one long catch-up cycle does not flap readiness.
pub const COMPACTOR_MIN_STALL_SECS: u64 = 600;

/// Current Unix time in whole seconds (0 if the clock reads before the epoch).
pub fn compactor_now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Default stall window for a daemon that runs every `interval_secs`:
/// [`COMPACTOR_STALL_INTERVALS`] intervals, never less than [`COMPACTOR_MIN_STALL_SECS`].
pub fn default_compactor_stall_secs(interval_secs: u64) -> u64 {
    interval_secs
        .max(1)
        .saturating_mul(COMPACTOR_STALL_INTERVALS)
        .max(COMPACTOR_MIN_STALL_SECS)
}

impl CompactorPrefixHealth {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            compact_errors_total: AtomicU64::new(0),
            gc_errors_total: AtomicU64::new(0),
            prune_errors_total: AtomicU64::new(0),
            stateless_maintain_errors_total: AtomicU64::new(0),
            consecutive_failures: AtomicU64::new(0),
            last_success_unix_secs: AtomicU64::new(0),
            started_unix_secs: AtomicU64::new(compactor_now_unix_secs()),
            cycles_total: AtomicU64::new(0),
            worker_exited: AtomicBool::new(false),
            last_error: std::sync::Mutex::new(None),
        }
    }

    pub fn last_error_string(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    /// Seconds since the last error-free cycle finished, counted from the worker start when
    /// no cycle has succeeded yet.
    pub fn secs_since_progress(&self, now_unix_secs: u64) -> u64 {
        let last_ok = self.last_success_unix_secs.load(Ordering::Acquire);
        let started = self.started_unix_secs.load(Ordering::Acquire);
        now_unix_secs.saturating_sub(last_ok.max(started))
    }

    /// True when no error-free cycle finished within `stall_after_secs`.
    pub fn is_stalled(&self, stall_after_secs: u64, now_unix_secs: u64) -> bool {
        self.secs_since_progress(now_unix_secs) > stall_after_secs
    }
}

fn compactor_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Readiness verdict for a compactor daemon, shared by `/readyz` and the readiness gauge.
///
/// A prefix is not ready when its worker exited, when it failed
/// [`COMPACTOR_MAX_CONSECUTIVE_FAILURES`] cycles in a row, or when it finished no error-free
/// cycle within `stall_after_secs` of its last success (or of its start). Only the stall check
/// catches a worker stuck inside an object-store call, because such a worker records no error.
///
/// `Ok` carries a JSON object for the `/readyz` `info` field. `Err` carries a JSON-escaped
/// message that names every prefix as `<prefix>: healthy` or `<prefix>: <reason>`.
pub fn compactor_readiness(
    healths: &[Arc<CompactorPrefixHealth>],
    stall_after_secs: u64,
    now_unix_secs: u64,
) -> std::result::Result<String, String> {
    if healths.is_empty() {
        return Err("no compactor prefixes are running".into());
    }
    let mut any_unready = false;
    let mut statuses: Vec<String> = Vec::with_capacity(healths.len());
    let mut items: Vec<String> = Vec::with_capacity(healths.len());
    for h in healths {
        let consec = h.consecutive_failures.load(Ordering::Acquire);
        let exited = h.worker_exited.load(Ordering::Acquire);
        let last_ok = h.last_success_unix_secs.load(Ordering::Acquire);
        let started = h.started_unix_secs.load(Ordering::Acquire);
        let since = h.secs_since_progress(now_unix_secs);
        let stalled = since > stall_after_secs;
        let failing = consec >= COMPACTOR_MAX_CONSECUTIVE_FAILURES;
        let ok = !exited && !failing && !stalled;
        if ok {
            statuses.push(format!("{}: healthy", h.prefix));
        } else {
            any_unready = true;
            let reason = if exited {
                "worker exited".to_string()
            } else if failing {
                h.last_error_string()
                    .unwrap_or_else(|| format!("{consec} consecutive failures"))
            } else {
                format!("stalled: no error-free cycle for {since}s (limit {stall_after_secs}s)")
            };
            statuses.push(format!("{}: {reason}", h.prefix));
        }
        items.push(format!(
            r#"{{"prefix":"{}","healthy":{ok},"consecutive_failures":{consec},"last_success_unix_secs":{last_ok},"started_unix_secs":{started},"secs_since_progress":{since},"stalled":{stalled},"worker_exited":{exited}}}"#,
            compactor_json_escape(&h.prefix)
        ));
    }
    if any_unready {
        return Err(compactor_json_escape(&statuses.join("; ")));
    }
    Ok(format!(
        r#"{{"active":true,"stall_after_secs":{stall_after_secs},"prefixes":[{}]}}"#,
        items.join(",")
    ))
}

struct CompactorExitGuard(Arc<CompactorPrefixHealth>);
impl Drop for CompactorExitGuard {
    fn drop(&mut self) {
        self.0.worker_exited.store(true, Ordering::Release);
    }
}

impl StatelessCompactor {
    pub fn new(
        worker_id: impl Into<String>,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        scratch_dir: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::new_with_keyring(
            worker_id,
            store,
            prefix,
            scratch_dir,
            KeyRing::from_optional_key(encryption_key),
        )
    }

    pub fn new_with_keyring(
        worker_id: impl Into<String>,
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
        scratch_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        fs::create_dir_all(scratch_dir.as_ref())?;
        let catalog = ManifestCatalog::new(store.clone(), prefix).with_key_ring(key_ring.clone());
        Ok(Self {
            worker_id: worker_id.into(),
            store,
            catalog,
            scratch_dir: scratch_dir.as_ref().to_path_buf(),
            key_ring,
            target_segment_rows: 131_072,
            time_bucket_ns: 3_600_000_000_000, // 1 hour
            dedup_window_cap: DEFAULT_DEDUP_WINDOW_CAP,
            segment_pin_checker: None,
        })
    }

    /// Attach a Copy-on-Write branch segment pin checker so compaction and deferred GC NEVER
    /// retire or delete any immutable `.tseg`/`.ctseg` segment pinned by a live branch.
    pub fn with_segment_pin_checker(mut self, checker: SegmentPinChecker) -> Self {
        self.segment_pin_checker = Some(checker);
        self
    }

    /// Update or clear the Copy-on-Write branch segment pin checker.
    pub fn set_segment_pin_checker(&mut self, checker: Option<SegmentPinChecker>) {
        self.segment_pin_checker = checker;
    }

    #[inline]
    fn is_segment_pinned(&self, segment_id: u64) -> bool {
        self.segment_pin_checker
            .as_ref()
            .is_some_and(|check| check(segment_id))
    }

    #[inline]
    fn is_object_key_pinned(&self, object_key: &str) -> bool {
        self.segment_pin_checker.as_ref().is_some_and(|check| {
            parse_segment_id_from_key(object_key).is_some_and(|sid| check(sid))
        })
    }

    pub fn catalog(&self) -> &ManifestCatalog {
        &self.catalog
    }

    /// The sync/async stateless ingest manifest is independent of the
    /// object-store-primary catalog. A prefix can contain both namespaces.
    pub fn maintain_stateless_ingest(&self, grace_secs: u64) -> Result<(usize, usize, usize)> {
        use crate::storage::stateless_ingest::{StatelessS3Config, StatelessS3Ingestor};
        let config = StatelessS3Config::new(&self.catalog.prefix, &self.scratch_dir)
            .with_gc_grace_secs(grace_secs);
        let ingestor = StatelessS3Ingestor::new(self.store.clone(), config)
            .with_key_ring(self.key_ring.clone().map(Arc::new));
        let (segments, rows) = ingestor.compact_until_idle()?;
        let gc = ingestor.gc_orphan_segments(ingestor.config().effective_gc_grace_secs())?;
        Ok((segments, rows, gc.orphans_deleted))
    }

    /// Switch this prefix's stateless ingest manifest to the queued format, in which
    /// compaction queues retired segments and orphan GC keeps them for the grace period after
    /// their retirement. Run it only once every pod that reads or writes the prefix runs a
    /// release that reads the format. Returns the version of the first manifest in the format
    /// (or of the latest one if the prefix already uses it), or `None` when the prefix has no
    /// stateless ingest manifest.
    pub fn finalize_stateless_manifest(&self, grace_secs: u64) -> Result<Option<u64>> {
        use crate::storage::stateless_ingest::{
            load_latest_stateless_manifest, StatelessS3Config, StatelessS3Ingestor,
        };
        if load_latest_stateless_manifest(self.store.as_ref(), &self.catalog.prefix, 0)?.is_none() {
            return Ok(None);
        }
        let config = StatelessS3Config::new(&self.catalog.prefix, &self.scratch_dir)
            .with_gc_grace_secs(grace_secs);
        StatelessS3Ingestor::new(self.store.clone(), config)
            .finalize_retired_segment_queue()
            .map(Some)
    }

    /// Spawn a continuous background compaction + deferred GC + manifest pruning daemon loop!
    pub fn spawn_daemon(
        self: Arc<Self>,
        interval: Duration,
        gc_grace_ns: u64,
        keep_manifests: usize,
        max_segments: usize,
        max_rows: usize,
    ) -> CompactorDaemonHandle {
        self.spawn_daemon_with_health(interval, gc_grace_ns, keep_manifests, max_segments, max_rows)
            .0
    }

    /// Spawn a background compactor worker that records per-step errors, consecutive failures,
    /// last-success timestamp, and worker exit state in the returned [`CompactorPrefixHealth`].
    pub fn spawn_daemon_with_health(
        self: Arc<Self>,
        interval: Duration,
        gc_grace_ns: u64,
        keep_manifests: usize,
        max_segments: usize,
        max_rows: usize,
    ) -> (CompactorDaemonHandle, Arc<CompactorPrefixHealth>) {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let health = Arc::new(CompactorPrefixHealth::new(self.catalog.prefix()));
        let health_bg = Arc::clone(&health);
        let thread = thread::spawn(move || {
            let _exit_guard = CompactorExitGuard(Arc::clone(&health_bg));
            let sleep_step = Duration::from_millis(100);
            let mut last_log_at: Option<std::time::Instant> = None;
            while !stop_bg.load(Ordering::Acquire) {
                let mut cycle_err: Option<String> = None;
                let pfx = self.catalog.prefix();
                let mut record_step_err = |step: &str, counter: &AtomicU64, err: &DbError| {
                    counter.fetch_add(1, Ordering::Relaxed);
                    let msg = format!("{step}: {err}");
                    let consec = health_bg.consecutive_failures.load(Ordering::Acquire);
                    let should_log = consec < 5
                        || last_log_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(30));
                    if should_log {
                        eprintln!("[trajectdb-compactor] prefix='{pfx}' step='{step}' error: {err}");
                        last_log_at = Some(std::time::Instant::now());
                    }
                    cycle_err = Some(msg);
                };

                if let Err(e) = self.maintain_stateless_ingest(gc_grace_ns / 1_000_000_000) {
                    record_step_err(
                        "stateless_maintain",
                        &health_bg.stateless_maintain_errors_total,
                        &e,
                    );
                }
                if let Err(e) = self.compact_with_retry(max_segments, max_rows, 4) {
                    record_step_err("compact", &health_bg.compact_errors_total, &e);
                }
                if let Err(e) = self.gc_retired_segments(gc_grace_ns) {
                    record_step_err("gc", &health_bg.gc_errors_total, &e);
                }
                if let Err(e) = self.catalog.prune_manifests(keep_manifests, gc_grace_ns) {
                    record_step_err("prune", &health_bg.prune_errors_total, &e);
                }

                if let Some(err_msg) = cycle_err {
                    health_bg.consecutive_failures.fetch_add(1, Ordering::AcqRel);
                    if let Ok(mut g) = health_bg.last_error.lock() {
                        *g = Some(err_msg);
                    }
                } else {
                    health_bg.consecutive_failures.store(0, Ordering::Release);
                    health_bg
                        .last_success_unix_secs
                        .store(compactor_now_unix_secs(), Ordering::Release);
                    if let Ok(mut g) = health_bg.last_error.lock() {
                        *g = None;
                    }
                }
                // Publish the cycle count after its outcome, so a reader that observes the
                // new count also observes that cycle's failure or success state.
                health_bg.cycles_total.fetch_add(1, Ordering::AcqRel);

                let mut slept = Duration::ZERO;
                while slept < interval && !stop_bg.load(Ordering::Acquire) {
                    let chunk = (interval - slept).min(sleep_step);
                    thread::sleep(chunk);
                    slept += chunk;
                }
            }
        });
        (
            CompactorDaemonHandle {
                stop,
                thread: Some(thread),
            },
            health,
        )
    }

    /// Execute one atomic CAS compaction round with time-bucketed size-tiered selection and DEFERRED GC:
    /// 1. Read latest manifest (`base_epoch`)
    /// 2. Pick up to `max_segments` small segments (`<= max_rows` combined), preferring same time bucket
    ///    so compaction preserves tight time-range zonemaps (falling back to adjacent small segments)
    /// 3. Merge into one compacted row-group `.tseg` and upload under a globally unique object key
    /// 4. Atomically commit `base_epoch + 1` (moving replaced keys into `retired_segments` tombstone queue!)
    /// 5. ONLY if `try_commit` conclusively reports `Ok(false)` (a DIFFERENT `commit_nonce` won),
    ///    delete our unreferenced orphan output `.tseg`! On ambiguous error, leave orphan for GC (zero data loss!).
    pub fn compact_once(&self, max_segments: usize, max_rows: usize) -> Result<CompactionReport> {
        let Some(base) = self.catalog.load_latest()? else {
            return Ok(CompactionReport {
                committed: false,
                cas_conflict: false,
                base_epoch: 0,
                new_epoch: None,
                input_segments: 0,
                compacted_rows: 0,
                output_key: None,
                retired_keys: Vec::new(),
            });
        };

        // Resolve full segment set across Iceberg-style partition refs + inline delta
        let all_base_segments = base.all_segments(self.store.as_ref())?;
        // Group candidate small segments by time bucket to preserve tight zonemaps; pick the
        // bucket with the most small segments (>= 2), else fall back to time-ordered small segments.
        let mut small: Vec<ManifestSegmentEntry> = all_base_segments
            .iter()
            .filter(|s| {
                s.row_count < self.target_segment_rows && !self.is_segment_pinned(s.segment_id)
            })
            .cloned()
            .collect();
        small.sort_by_key(|s| (s.min_start_ns, s.row_count, s.segment_id));

        let bucket_ns = self.time_bucket_ns.max(1);
        let mut buckets: BTreeMap<u64, Vec<ManifestSegmentEntry>> = BTreeMap::new();
        for seg in &small {
            buckets.entry(seg.min_start_ns / bucket_ns).or_default().push(seg.clone());
        }
        let candidates: Vec<ManifestSegmentEntry> = buckets
            .into_values()
            .filter(|b| b.len() >= 2)
            .max_by_key(|b| b.len())
            .unwrap_or(small);

        let mut selected: Vec<ManifestSegmentEntry> = Vec::new();
        let mut selected_rows = 0usize;
        for seg in candidates {
            if !selected.is_empty()
                && (selected.len() >= max_segments
                    || selected_rows.saturating_add(seg.row_count as usize) > max_rows)
            {
                break;
            }
            selected_rows = selected_rows.saturating_add(seg.row_count as usize);
            selected.push(seg);
        }
        if selected.len() < 2 {
            return Ok(CompactionReport {
                committed: false,
                cas_conflict: false,
                base_epoch: base.epoch,
                new_epoch: None,
                input_segments: 0,
                compacted_rows: 0,
                output_key: None,
                retired_keys: Vec::new(),
            });
        }

        // Bounded streaming K-way row-group min-heap merge across sorted input segments:
        // pulls at most ONE compressed row group per input segment at a time (never loads all
        // input segments simultaneously into memory!), aligns per-trace `trace_proj` sort keys
        // with `ColumnarSegment::write`, deduplicates `(trace_id, span_id)` in strictly bounded
        // memory (O(1) `last_key` + bounded sliding window), and flushes bounded `.tseg` chunks!
        use std::collections::{BinaryHeap, HashMap, VecDeque};

        #[inline]
        fn span_proj_key(sp: &crate::model::span::Span) -> &str {
            sp.attributes
                .get("project_id")
                .or_else(|| sp.attributes.get("org_id"))
                .or_else(|| sp.attributes.get("workspace_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
        }

        struct SegRgCursor {
            seg: ColumnarSegment,
            rg_indices: VecDeque<u32>,
            legacy_done: bool,
            emitted_ord: usize,
            last_trace: Option<(crate::model::ids::TraceId, String)>,
            buf: VecDeque<(String, crate::model::span::Span)>,
        }
        impl SegRgCursor {
            fn refill_from_spans(&mut self, spans: Vec<crate::model::span::Span>) {
                if spans.is_empty() {
                    return;
                }
                // Match `ColumnarSegment::write`'s exact per-trace `trace_proj` sort key so
                // untagged spans inside a tagged trace stay monotonically sorted in the heap!
                let mut trace_proj: HashMap<crate::model::ids::TraceId, String> =
                    HashMap::with_capacity(spans.len() / 4 + 1);
                if let Some((prev_tid, prev_proj)) = &self.last_trace
                    && !prev_proj.is_empty()
                {
                    trace_proj.insert(*prev_tid, prev_proj.clone());
                }
                for s in &spans {
                    let pk = span_proj_key(s);
                    trace_proj
                        .entry(s.trace_id)
                        .and_modify(|cur| {
                            if cur.is_empty() && !pk.is_empty() {
                                *cur = pk.to_string();
                            }
                        })
                        .or_insert_with(|| pk.to_string());
                }
                if let Some(last_sp) = spans.last() {
                    let lp = trace_proj
                        .get(&last_sp.trace_id)
                        .cloned()
                        .unwrap_or_default();
                    self.last_trace = Some((last_sp.trace_id, lp));
                }
                for sp in spans {
                    let proj = trace_proj.get(&sp.trace_id).cloned().unwrap_or_default();
                    self.buf.push_back((proj, sp));
                }
            }

            fn next_span(&mut self) -> Result<Option<(String, crate::model::span::Span, usize)>> {
                if self.buf.is_empty() {
                    if self.seg.has_row_groups() {
                        if let Some(rg_idx) = self.rg_indices.pop_front() {
                            let spans = self.seg.read_row_group(rg_idx)?;
                            self.refill_from_spans(spans);
                        }
                    } else if !self.legacy_done {
                        self.legacy_done = true;
                        let spans = self.seg.read_all_spans()?;
                        self.refill_from_spans(spans);
                    }
                }
                Ok(self.buf.pop_front().map(|(proj, sp)| {
                    let ord = self.emitted_ord;
                    self.emitted_ord += 1;
                    (proj, sp, ord)
                }))
            }
        }
        #[inline]
        fn extract_attr_scope_from_cols(
            row_id: u32,
            col_rls_scope: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_proj: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_tenant: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_org: Option<&crate::storage::attr_store::DecodedAttrColumn>,
            col_ws: Option<&crate::storage::attr_store::DecodedAttrColumn>,
        ) -> String {
            if let Some(col) = col_rls_scope
                && let Some(JsonValue::String(s)) = col.get_row(row_id)
            {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
            for col in [col_proj, col_tenant, col_org, col_ws].into_iter().flatten() {
                if let Some(val) = col.get_row(row_id) {
                    match val {
                        JsonValue::String(s) if !s.trim().is_empty() => {
                            return s.trim().to_string();
                        }
                        JsonValue::Int(i) => return i.to_string(),
                        _ => {}
                    }
                }
            }
            String::new()
        }

        #[derive(Eq, PartialEq)]
        struct MergeHeapEntry {
            primary_project: String,
            trace_id: crate::model::ids::TraceId,
            start_ns: u64,
            span_id: SpanId,
            tenant_scope: String,
            raw_span_id: Option<String>,
            version: u64,
            is_deleted: bool,
            segment_id: u64,
            row_ord: usize,
            cursor_idx: usize,
        }
        impl Ord for MergeHeapEntry {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                // Reverse for min-heap matching `.tseg` physical sort order
                // `(trace_proj ASC, trace_id ASC, start_ns ASC, span_id ASC)`,
                // partitioning distinct `SpanLwwKey`s (`tenant_scope`, `raw_span_id`) cleanly,
                // and breaking duplicate `SpanLwwKey` ties by `lww_winner_replaces` order
                // (`version DESC, is_deleted DESC, segment_id DESC, row_ord DESC`)!
                other
                    .primary_project
                    .cmp(&self.primary_project)
                    .then_with(|| other.trace_id.cmp(&self.trace_id))
                    .then_with(|| other.start_ns.cmp(&self.start_ns))
                    .then_with(|| other.span_id.cmp(&self.span_id))
                    .then_with(|| other.tenant_scope.cmp(&self.tenant_scope))
                    .then_with(|| other.raw_span_id.cmp(&self.raw_span_id))
                    .then_with(|| self.version.cmp(&other.version))
                    .then_with(|| self.is_deleted.cmp(&other.is_deleted))
                    .then_with(|| self.segment_id.cmp(&other.segment_id))
                    .then_with(|| self.row_ord.cmp(&other.row_ord))
                    .then_with(|| other.cursor_idx.cmp(&self.cursor_idx))
            }
        }
        impl PartialOrd for MergeHeapEntry {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut cursors: Vec<SegRgCursor> = Vec::with_capacity(selected.len());
        let mut cursor_seg_ids: Vec<u64> = Vec::with_capacity(selected.len());
        let mut min_lsn = u64::MAX;
        let mut max_lsn = 0u64;
        for entry in &selected {
            let remote_seg = ColumnarSegment::open_remote_with_keyring(
                self.scratch_dir.join(&entry.filename),
                entry.object_key.clone(),
                entry.file_size_bytes,
                self.store.clone(),
                self.key_ring.clone(),
            )?;
            min_lsn = min_lsn.min(remote_seg.zonemap.min_lsn);
            max_lsn = max_lsn.max(entry.max_lsn).max(remote_seg.zonemap.max_lsn);
            let rg_indices: VecDeque<u32> = if remote_seg.has_row_groups() {
                let mut rgs: Vec<u32> = remote_seg
                    .read_row_group_dir()?
                    .into_iter()
                    .map(|rg| rg.rg_idx)
                    .collect();
                rgs.sort_unstable();
                rgs.into_iter().collect()
            } else {
                VecDeque::new()
            };
            cursors.push(SegRgCursor {
                seg: remote_seg,
                rg_indices,
                legacy_done: false,
                emitted_ord: 0,
                last_trace: None,
                buf: VecDeque::new(),
            });
            cursor_seg_ids.push(entry.segment_id);
        }
        if min_lsn == u64::MAX {
            min_lsn = 0;
        }

        // Global O(1)-per-span LWW winner index across the compaction batch (ONLY allocated when
        // input segments actually contain LWW attributes `_version` / `_peerdb_version` /
        // `is_deleted` / `_peerdb_is_deleted`, so non-LWW compactions pay ZERO extra RAM!).
        // Guarantees exact LWW deduplication & tombstone suppression EVEN WHEN `start_ns` changes
        // across versions and rows are non-adjacent in merge sort order or span chunk boundaries!
        let lww_probe_keys = [
            "_version".to_string(),
            "_peerdb_version".to_string(),
            "is_deleted".to_string(),
            "_peerdb_is_deleted".to_string(),
        ];
        let mut seg_lww_probe = Vec::with_capacity(cursors.len());
        let mut has_any_lww = false;
        for c in &cursors {
            let probed = c.seg.read_shredded_attributes(&lww_probe_keys)?;
            if probed.values().any(|col| !col.is_empty()) {
                has_any_lww = true;
            }
            seg_lww_probe.push(probed);
        }

        let mut seg_base_rank = vec![0usize; cursors.len()];
        let global_lww_winners: Option<HashMap<SpanLwwKey, (u64, bool, usize, bool)>> =
            if has_any_lww {
            let mut order: Vec<(u64, usize)> = cursor_seg_ids
                .iter()
                .enumerate()
                .map(|(i, &sid)| (sid, i))
                .collect();
            order.sort_unstable();
            let mut next_rank = 0usize;
            for &(_, idx) in &order {
                seg_base_rank[idx] = next_rank;
                next_rank =
                    next_rank.saturating_add(cursors[idx].seg.zonemap.row_count as usize + 1);
            }

            let extra_attr_keys = [
                ATTR_RLS_TENANT_SCOPE.to_string(),
                "project_id".to_string(),
                "tenant_id".to_string(),
                "org_id".to_string(),
                "workspace_id".to_string(),
                ATTR_RAW_SPAN_ID.to_string(),
                crate::model::ids::ATTR_PARTIAL_MASK.to_string(),
            ];
            let mut winners: HashMap<SpanLwwKey, (u64, bool, usize, bool)> =
                HashMap::with_capacity(selected_rows);

            for (idx, c) in cursors.iter().enumerate() {
                let cols = c
                    .seg
                    .read_projected_columns(ColMask(ColMask::TRACE_ID | ColMask::SPAN_ID))?;
                let trace_ids = cols.trace_ids.as_deref().ok_or_else(|| {
                    DbError::Corruption("compactor missing col_trace_ids projection".into())
                })?;
                let span_ids = cols.span_ids.as_deref().ok_or_else(|| {
                    DbError::Corruption("compactor missing col_span_ids projection".into())
                })?;
                let lww_cols = &seg_lww_probe[idx];
                let extra_cols = c.seg.read_shredded_attributes(&extra_attr_keys)?;
                let col_ver = lww_cols.get("_version");
                let col_pver = lww_cols.get("_peerdb_version");
                let col_del = lww_cols.get("is_deleted");
                let col_pdel = lww_cols.get("_peerdb_is_deleted");
                let col_rls_scope = extra_cols.get(ATTR_RLS_TENANT_SCOPE);
                let col_proj = extra_cols.get("project_id");
                let col_tenant = extra_cols.get("tenant_id");
                let col_org = extra_cols.get("org_id");
                let col_ws = extra_cols.get("workspace_id");
                let col_raw_sid = extra_cols.get(ATTR_RAW_SPAN_ID);
                let col_partial_mask = extra_cols.get(crate::model::ids::ATTR_PARTIAL_MASK);
                // If `ATTR_PARTIAL_MASK` could live in unindexed overflow attributes (segments
                // exceeding `DEFAULT_MAX_DYNAMIC_PATHS` or truncated attribute indexes), treat
                // live rows as potential partial-mask carriers so streaming resolution never drops
                // older fields on overflowed segments.
                let partial_mask_may_overflow = col_partial_mask.is_none()
                    && !matches!(
                        c.seg.has_any_shredded_attr_key(&[crate::model::ids::ATTR_PARTIAL_MASK]),
                        Ok(Some(false))
                    );

                let mut live_ord = 0usize;
                let row_count = trace_ids.len().min(span_ids.len());
                for row_idx in 0..row_count {
                    if c.seg.is_row_deleted(row_idx) {
                        continue;
                    }
                    let r = row_idx as u32;
                    let tenant_scope = extract_attr_scope_from_cols(
                        r, col_rls_scope, col_proj, col_tenant, col_org, col_ws,
                    );
                    let raw_span_id = col_raw_sid
                        .and_then(|col| col.get_row(r))
                        .and_then(|v| match v {
                            JsonValue::String(s) if !s.is_empty() => Some(s),
                            _ => None,
                        });
                    let has_partial = partial_mask_may_overflow
                        || col_partial_mask
                            .and_then(|col| col.get_row(r))
                            .is_some_and(|v| matches!(v, JsonValue::String(s) if !s.is_empty()));
                    // Projected columns follow the same precedence and parsing as reads.
                    let ver = crate::model::span::lww_version_from_fields(
                        col_ver.and_then(|col| col.get_row(r)).as_ref(),
                        col_pver.and_then(|col| col.get_row(r)).as_ref(),
                    );
                    let is_del = crate::model::span::lww_deleted_from_fields(
                        col_del.and_then(|col| col.get_row(r)).as_ref(),
                        col_pdel.and_then(|col| col.get_row(r)).as_ref(),
                    );

                    let key = SpanLwwKey {
                        tenant_scope,
                        trace_id: trace_ids[row_idx],
                        span_id: span_ids[row_idx],
                        raw_span_id,
                    };
                    let rank = seg_base_rank[idx] + live_ord;
                    live_ord += 1;

                    winners
                        .entry(key)
                        .and_modify(|cur| {
                            if lww_winner_replaces(cur.0, cur.1, cur.2, ver, is_del, rank) {
                                *cur = (ver, is_del, rank, has_partial);
                            }
                        })
                        .or_insert((ver, is_del, rank, has_partial));
                }
            }
            Some(winners)
        } else {
            None
        };
        drop(seg_lww_probe);

        // Pre-resolve partial-span winners across all selected segments in strictly version-DESC
        // order using projected `(trace_id, span_id)` + chunked `read_spans_at_rows` so memory
        // stays strictly bounded by the partial-update keys rather than full segment size.
        let mut resolved_streaming_partials: HashMap<SpanLwwKey, Span> = HashMap::new();
        if let Some(ref winners) = global_lww_winners {
            let partial_keys: HashSet<SpanLwwKey> = winners
                .iter()
                .filter(|&(_, &(_, del, _, has_p))| !del && has_p)
                .map(|(k, _)| k.clone())
                .collect();
            if !partial_keys.is_empty() {
                let partial_id_pairs: HashSet<(TraceId, SpanId)> = partial_keys
                    .iter()
                    .map(|k| (k.trace_id, k.span_id))
                    .collect();
                let mut mergers: HashMap<SpanLwwKey, SpanLwwMerger> =
                    HashMap::with_capacity(partial_keys.len());
                for (idx, c) in cursors.iter().enumerate() {
                    let any_bloom = partial_id_pairs.iter().any(|(tid, sid)| {
                        c.seg.zonemap.may_match_trace(tid) && c.seg.zonemap.may_match_span(sid)
                    });
                    if !any_bloom {
                        continue;
                    }
                    let cols = c
                        .seg
                        .read_projected_columns(ColMask(ColMask::TRACE_ID | ColMask::SPAN_ID))?;
                    let (Some(tids), Some(sids)) =
                        (cols.trace_ids.as_deref(), cols.span_ids.as_deref())
                    else {
                        continue;
                    };
                    let row_count = tids.len().min(sids.len());
                    let mut live_ord = 0usize;
                    let mut matched: Vec<(u32, usize)> = Vec::new();
                    for row_idx in 0..row_count {
                        if c.seg.is_row_deleted(row_idx) {
                            continue;
                        }
                        let cur_ord = live_ord;
                        live_ord += 1;
                        if partial_id_pairs.contains(&(tids[row_idx], sids[row_idx])) {
                            matched.push((row_idx as u32, cur_ord));
                        }
                    }
                    for chunk in matched.chunks(1024) {
                        let rids: Vec<u32> = chunk.iter().map(|&(r, _)| r).collect();
                        let spans = c.seg.read_spans_at_rows(&rids)?;
                        for (&(_, cur_ord), sp) in chunk.iter().zip(spans) {
                            let key = sp.lww_key();
                            if !partial_keys.contains(&key) {
                                continue;
                            }
                            let rank = seg_base_rank[idx] + cur_ord;
                            let ver = sp.lww_version();
                            let del = sp.is_lww_deleted();
                            match mergers.get_mut(&key) {
                                Some(m) => {
                                    m.push(ver, del, rank as u128, sp);
                                }
                                None => {
                                    mergers
                                        .insert(key, SpanLwwMerger::new(ver, del, rank as u128, sp));
                                }
                            }
                        }
                    }
                }
                for (k, m) in mergers {
                    let (_, del, _, merged_sp) = m.finalize();
                    if !del {
                        resolved_streaming_partials.insert(k, merged_sp);
                    }
                }
            }
        }

        // Determine whether OTHER uncompacted segments / time buckets exist outside `selected`:
        // whenever ANY segment remains outside `selected` (another time bucket, a large segment
        // `>= target_segment_rows`, or a pinned segment), ALWAYS retain winning tombstones as
        // compact tombstone rows regardless of `start_ns` age (`TRA-38`) so older live versions
        // in unselected segments NEVER resurrect!
        let has_uncompacted_segments = selected.len() < all_base_segments.len();

        let mut heap: BinaryHeap<MergeHeapEntry> = BinaryHeap::new();
        let mut head_spans: Vec<Option<crate::model::span::Span>> = vec![None; cursors.len()];
        for (idx, slot) in head_spans.iter_mut().enumerate() {
            if let Some((proj, sp, row_ord)) = cursors[idx].next_span()? {
                heap.push(MergeHeapEntry {
                    primary_project: proj,
                    trace_id: sp.trace_id,
                    start_ns: sp.start_ns,
                    span_id: sp.span_id,
                    tenant_scope: sp.lww_tenant_scope(),
                    raw_span_id: sp.raw_span_id().map(|s| s.to_string()),
                    version: sp.lww_version(),
                    is_deleted: sp.is_lww_deleted(),
                    segment_id: cursor_seg_ids[idx],
                    row_ord,
                    cursor_idx: idx,
                });
                *slot = Some(sp);
            }
        }

        let chunk_limit = self.target_segment_rows.max(1) as usize;
        let mut next_seg_id = base.next_segment_id.max(
            all_base_segments
                .iter()
                .map(|s| s.segment_id + 1)
                .max()
                .unwrap_or(1),
        );
        let run_nonce = SpanId::new_random().to_hex();
        let run_dir = self.scratch_dir.join(format!("run_{run_nonce}"));
        fs::create_dir_all(&run_dir)?;

        let mut out_batch: Vec<Option<crate::model::span::Span>> =
            Vec::with_capacity(selected_rows.min(chunk_limit));
        let mut live_in_batch = 0usize;
        let mut built_entries: Vec<ManifestSegmentEntry> = Vec::new();
        let mut built_catalog_inputs: Vec<SegmentCatalogInput> = Vec::new();
        let mut uploaded_keys: Vec<String> = Vec::new();
        let mut total_compacted_rows = 0usize;
        // Strictly bounded tenant-isolated dedup for non-LWW runs (zero extra RAM vs LWW global winner map):
        // - O(1) consecutive `last_key` catches sorted duplicates across arbitrary petabyte runs
        // - Bounded FIFO sliding window (`<= dedup_window_cap`) catches out-of-order duplicates!
        struct LwwEntryMeta {
            version: u64,
            segment_id: u64,
            batch_slot: Option<usize>,
        }
        let dedup_cap = self.dedup_window_cap.max(1);
        let init_dedup_cap = if global_lww_winners.is_some() {
            0
        } else {
            selected_rows.min(dedup_cap)
        };
        let mut last_key: Option<(SpanLwwKey, u64, u64)> = None;
        let mut seen_meta: HashMap<SpanLwwKey, LwwEntryMeta> =
            HashMap::with_capacity(init_dedup_cap);
        let mut seen_order: VecDeque<SpanLwwKey> = VecDeque::with_capacity(init_dedup_cap);

        let flush_chunk = |batch: &mut Vec<Option<crate::model::span::Span>>,
                           live_cnt: &mut usize,
                           seen_meta: &mut HashMap<SpanLwwKey, LwwEntryMeta>,
                           seg_id: &mut u64,
                           built_entries: &mut Vec<ManifestSegmentEntry>,
                           built_catalog_inputs: &mut Vec<SegmentCatalogInput>,
                           uploaded_keys: &mut Vec<String>,
                           total_rows: &mut usize|
         -> Result<()> {
            let live_spans: Vec<crate::model::span::Span> = batch.drain(..).flatten().collect();
            *live_cnt = 0;
            for meta in seen_meta.values_mut() {
                meta.batch_slot = None;
            }
            if live_spans.is_empty() {
                return Ok(());
            }
            let sid = *seg_id;
            *seg_id += 1;
            let built = ColumnarSegment::write_with_keyring(
                &run_dir,
                sid,
                min_lsn,
                max_lsn,
                &live_spans,
                self.key_ring.clone(),
            )?;
            let raw_bytes = fs::read(&built.path)?;
            let tidx_local = crate::storage::fst_index::tidx_path_for_segment(&built.path);
            let tidx_bytes = if tidx_local.exists() {
                let bytes = fs::read(&tidx_local)?;
                let _ = fs::remove_file(&tidx_local);
                Some(bytes)
            } else {
                None
            };
            let _ = fs::remove_file(&built.path);
            let output_key = self.catalog.segment_key(sid);
            let output_filename = format!("seg_{sid:08}.tseg");
            self.store.put(&output_key, &raw_bytes)?;
            uploaded_keys.push(output_key.clone());
            // Upload Row-ID-aligned `.tidx` FST inverted index sidecar alongside compacted `.tseg`
            // so compacted remote segments retain full FST index acceleration immediately!
            if let Some(tb) = tidx_bytes {
                let tidx_key = crate::storage::fst_index::tidx_key_for_segment_key(&output_key);
                self.store.put(&tidx_key, &tb)?;
            }
            let mut tenants_set: HashSet<String> = HashSet::new();
            let mut projects_set: HashSet<String> = HashSet::new();
            let mut trace_set: HashSet<String> = HashSet::new();
            for sp in &live_spans {
                let ts = sp.tenant_scope();
                if !ts.is_empty() {
                    tenants_set.insert(ts);
                }
                if let Some(p) = sp
                    .attributes
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    projects_set.insert(p.to_string());
                }
                trace_set.insert(sp.trace_id.to_hex());
            }
            *total_rows += live_spans.len();
            built_catalog_inputs.push(SegmentCatalogInput {
                segment_id: sid,
                object_key: output_key.clone(),
                min_start_ns: built.zonemap.min_start_ns,
                max_start_ns: built.zonemap.max_start_ns,
                row_count: built.zonemap.row_count as u64,
                byte_size: raw_bytes.len() as u64,
                tenants: tenants_set.into_iter().collect(),
                projects: projects_set.into_iter().collect(),
                models: built.zonemap.models.iter().cloned().collect(),
                trace_ids: trace_set.into_iter().collect(),
            });
            built_entries.push(ManifestSegmentEntry {
                segment_id: sid,
                filename: output_filename,
                object_key: output_key,
                file_size_bytes: raw_bytes.len() as u64,
                row_count: built.zonemap.row_count as u64,
                min_start_ns: built.zonemap.min_start_ns,
                max_start_ns: built.zonemap.max_start_ns,
                min_lsn: built.zonemap.min_lsn,
                max_lsn: built.zonemap.max_lsn,
            });
            Ok(())
        };

        let merge_res: Result<()> = (|| {
            while let Some(top) = heap.pop() {
                let idx = top.cursor_idx;
                let ver = top.version;
                let seg_id = top.segment_id;
                let row_ord = top.row_ord;
                let sp = head_spans[idx].take().unwrap();
                if let Some((next_proj, next_sp, next_ord)) = cursors[idx].next_span()? {
                    heap.push(MergeHeapEntry {
                        primary_project: next_proj,
                        trace_id: next_sp.trace_id,
                        start_ns: next_sp.start_ns,
                        span_id: next_sp.span_id,
                        tenant_scope: next_sp.lww_tenant_scope(),
                        raw_span_id: next_sp.raw_span_id().map(|s| s.to_string()),
                        version: next_sp.lww_version(),
                        is_deleted: next_sp.is_lww_deleted(),
                        segment_id: cursor_seg_ids[idx],
                        row_ord: next_ord,
                        cursor_idx: idx,
                    });
                    head_spans[idx] = Some(next_sp);
                }
                let k = SpanLwwKey {
                    tenant_scope: top.tenant_scope,
                    trace_id: top.trace_id,
                    span_id: top.span_id,
                    raw_span_id: top.raw_span_id,
                };

                // Exact global LWW winner filter when LWW attributes exist on the compaction batch:
                // handles arbitrary `start_ns` shifts across versions AND unconditionally retains
                // compact winning tombstones whenever ANY uncompacted segment remains outside
                // `selected` (`TRA-38`), preventing resurrection from older buckets, large segments,
                // or pinned segments regardless of event-time age!
                if let Some(ref winners) = global_lww_winners {
                    let rank = seg_base_rank[idx] + row_ord;
                    let Some(&(win_ver, win_del, win_rank, _)) = winners.get(&k) else {
                        continue;
                    };
                    if ver != win_ver || rank != win_rank {
                        continue;
                    }
                    let row_to_emit = if win_del {
                        if has_uncompacted_segments {
                            sp.compact_tombstone_copy()
                        } else {
                            continue;
                        }
                    } else if let Some(merged_sp) = resolved_streaming_partials.remove(&k) {
                        merged_sp
                    } else {
                        sp
                    };
                    out_batch.push(Some(row_to_emit));
                    live_in_batch += 1;
                    if live_in_batch >= chunk_limit {
                        flush_chunk(
                            &mut out_batch,
                            &mut live_in_batch,
                            &mut seen_meta,
                            &mut next_seg_id,
                            &mut built_entries,
                            &mut built_catalog_inputs,
                            &mut uploaded_keys,
                            &mut total_compacted_rows,
                        )?;
                    }
                    continue;
                }

                let is_del = sp.is_lww_deleted();

                // O(1) sorted consecutive fast-path: highest `(version, segment_id)` already popped first!
                if let Some((ref lk, lver, lseg)) = last_key
                    && lk == &k
                    && (ver, seg_id) <= (lver, lseg)
                {
                    continue;
                }

                if let Some(prev) = seen_meta.get(&k) {
                    if (ver, seg_id) <= (prev.version, prev.segment_id) {
                        continue;
                    }
                    let prev_slot = prev.batch_slot;
                    // Strictly newer `_version` (or newer segment tie-break) arrived out-of-order:
                    // supersede or physically drop the earlier buffered copy!
                    if let Some(slot) = prev_slot {
                        if is_del {
                            if out_batch[slot].take().is_some() {
                                live_in_batch = live_in_batch.saturating_sub(1);
                            }
                            seen_meta.insert(
                                k.clone(),
                                LwwEntryMeta {
                                    version: ver,
                                    segment_id: seg_id,
                                    batch_slot: None,
                                },
                            );
                        } else {
                            out_batch[slot] = Some(sp);
                            seen_meta.insert(
                                k.clone(),
                                LwwEntryMeta {
                                    version: ver,
                                    segment_id: seg_id,
                                    batch_slot: Some(slot),
                                },
                            );
                        }
                    } else if is_del {
                        seen_meta.insert(
                            k.clone(),
                            LwwEntryMeta {
                                version: ver,
                                segment_id: seg_id,
                                batch_slot: None,
                            },
                        );
                    } else {
                        let slot = out_batch.len();
                        out_batch.push(Some(sp));
                        live_in_batch += 1;
                        seen_meta.insert(
                            k.clone(),
                            LwwEntryMeta {
                                version: ver,
                                segment_id: seg_id,
                                batch_slot: Some(slot),
                            },
                        );
                    }
                    last_key = Some((k, ver, seg_id));
                    if live_in_batch >= chunk_limit {
                        flush_chunk(
                            &mut out_batch,
                            &mut live_in_batch,
                            &mut seen_meta,
                            &mut next_seg_id,
                            &mut built_entries,
                            &mut built_catalog_inputs,
                            &mut uploaded_keys,
                            &mut total_compacted_rows,
                        )?;
                    }
                    continue;
                }

                if seen_meta.len() >= dedup_cap
                    && let Some(evicted) = seen_order.pop_front()
                {
                    seen_meta.remove(&evicted);
                }
                seen_order.push_back(k.clone());
                last_key = Some((k.clone(), ver, seg_id));

                if is_del {
                    // Winning version is marked `is_deleted` -> physically drop span (and remember
                    // its version so older copies in lower-version segments are dropped too!).
                    seen_meta.insert(
                        k,
                        LwwEntryMeta {
                            version: ver,
                            segment_id: seg_id,
                            batch_slot: None,
                        },
                    );
                } else {
                    let slot = out_batch.len();
                    out_batch.push(Some(sp));
                    live_in_batch += 1;
                    seen_meta.insert(
                        k,
                        LwwEntryMeta {
                            version: ver,
                            segment_id: seg_id,
                            batch_slot: Some(slot),
                        },
                    );
                    if live_in_batch >= chunk_limit {
                        flush_chunk(
                            &mut out_batch,
                            &mut live_in_batch,
                            &mut seen_meta,
                            &mut next_seg_id,
                            &mut built_entries,
                            &mut built_catalog_inputs,
                            &mut uploaded_keys,
                            &mut total_compacted_rows,
                        )?;
                    }
                }
            }
            flush_chunk(
                &mut out_batch,
                &mut live_in_batch,
                &mut seen_meta,
                &mut next_seg_id,
                &mut built_entries,
                &mut built_catalog_inputs,
                &mut uploaded_keys,
                &mut total_compacted_rows,
            )?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&run_dir);
        if let Err(e) = merge_res {
            for k in &uploaded_keys {
                let _ = self.store.delete(k);
                let _ = self
                    .store
                    .delete(&crate::storage::fst_index::tidx_key_for_segment_key(k));
            }
            return Err(e);
        }

        let output_key = uploaded_keys.first().cloned();
        let replaced_keys: HashSet<&str> =
            selected.iter().map(|s| s.object_key.as_str()).collect();
        let now_ns = now_unix_nanos();
        let next_epoch = base.epoch + 1;

        // Preserve unmodified Iceberg-style manifest partition files! Only rewrite a partition
        // if it actually contained one of the compacted segments (never collapses all partitions!).
        let mut kept_part_refs: Vec<String> = Vec::with_capacity(base.segment_list_refs.len());
        let mut inline_candidates: Vec<ManifestSegmentEntry> = Vec::new();
        for part_key in &base.segment_list_refs {
            let raw = self.store.get(part_key)?;
            let part_segs = parse_segment_list_bytes(&raw)?;
            let touched = part_segs
                .iter()
                .any(|s| replaced_keys.contains(s.object_key.as_str()));
            if !touched {
                kept_part_refs.push(part_key.clone());
            } else {
                for s in part_segs {
                    if !replaced_keys.contains(s.object_key.as_str()) {
                        inline_candidates.push(s);
                    }
                }
            }
        }
        for s in base.segments {
            if !replaced_keys.contains(s.object_key.as_str()) {
                inline_candidates.push(s);
            }
        }
        inline_candidates.extend(built_entries);
        let (inline_segs, seg_refs) =
            self.catalog
                .maybe_partition_segments(next_epoch, inline_candidates, kept_part_refs)?;
        let mut next_retired = base.retired_segments.clone();
        for s in &selected {
            next_retired.push(RetiredSegmentEntry {
                object_key: s.object_key.clone(),
                retired_at_ns: now_ns,
                retired_at_epoch: next_epoch,
            });
        }

        let replaced_keys_owned: HashSet<String> =
            selected.iter().map(|s| s.object_key.clone()).collect();
        let prior_cat = match base.catalog_v3_root_key.as_deref() {
            Some(rk) => Some(CatalogV3::open(
                self.store.clone(),
                rk,
                self.key_ring.clone(),
                DEFAULT_MAX_CACHED_LEAVES,
            )?),
            None => None,
        };
        let catv3_inputs_to_add: Vec<SegmentCatalogInput> = if prior_cat.is_some() {
            built_catalog_inputs
        } else {
            let built_keys: HashSet<&str> = built_catalog_inputs
                .iter()
                .map(|c| c.object_key.as_str())
                .collect();
            let mut full = Vec::new();
            for s in &all_base_segments {
                if !replaced_keys_owned.contains(&s.object_key)
                    && !built_keys.contains(s.object_key.as_str())
                {
                    full.push(manifest_entry_to_catalog_input(s));
                }
            }
            full.extend(built_catalog_inputs);
            full
        };
        let cat_nonce = CatalogV3::generate_commit_nonce();
        let catv3 = CatalogV3::append_or_rebuild_epoch_with_nonce(
            self.store.clone(),
            self.catalog.prefix(),
            next_epoch,
            cat_nonce,
            prior_cat.as_ref(),
            &catv3_inputs_to_add,
            &replaced_keys_owned,
            self.key_ring.clone(),
            DEFAULT_MAX_CACHED_LEAVES,
            false,
        )?;
        let catv3_root_key = catv3.root_key().to_string();

        let next_manifest = ObjectStoreManifest {
            epoch: next_epoch,
            parent_epoch: base.epoch,
            raft_checkpoint: base.raft_checkpoint,
            flushed_lsn: base.flushed_lsn.max(max_lsn),
            next_segment_id: next_seg_id,
            created_ns: now_ns,
            writer_id: self.worker_id.clone(),
            owner_id: Some(base.owner_id.unwrap_or(base.writer_id)),
            commit_nonce: SpanId::new_random().to_hex(),
            segments: inline_segs,
            segment_list_refs: seg_refs,
            eval_ssts: base.eval_ssts,
            retired_segments: next_retired,
            catalog_v3_root_key: Some(catv3_root_key.clone()),
            custom_tables_manifest_key: base.custom_tables_manifest_key,
            span_dedup_needed: base.span_dedup_needed,
        };

        // Atomic S3 Conditional CAS commit with commit_nonce ambiguity resolution!
        let won_cas = self.catalog.try_commit(&next_manifest)?;
        if !won_cas {
            // Conclusively confirmed a DIFFERENT commit_nonce won `next_epoch` -> safe to remove our orphans!
            for k in &uploaded_keys {
                let _ = self.store.delete(k);
                let _ = self
                    .store
                    .delete(&crate::storage::fst_index::tidx_key_for_segment_key(k));
            }
            // Remove ONLY this loser attempt's nonce-tagged `CATV3` root and newly written
            // `CATL3` leaves (never deletes prior-epoch reused leaves OR the winner's artifacts!).
            catv3.delete_attempt_artifacts(next_epoch, cat_nonce);
            return Ok(CompactionReport {
                committed: false,
                cas_conflict: true,
                base_epoch: base.epoch,
                new_epoch: None,
                input_segments: selected.len(),
                compacted_rows: total_compacted_rows,
                output_key: None,
                retired_keys: Vec::new(),
            });
        }
        CatalogV3::publish_latest_hint(
            self.store.as_ref(),
            self.catalog.prefix(),
            next_epoch,
            &catv3_root_key,
        );

        let retired_keys: Vec<String> = selected.into_iter().map(|s| s.object_key).collect();
        Ok(CompactionReport {
            committed: true,
            cas_conflict: false,
            base_epoch: base.epoch,
            new_epoch: Some(next_manifest.epoch),
            input_segments: retired_keys.len(),
            compacted_rows: total_compacted_rows,
            output_key,
            retired_keys,
        })
    }

    /// Deferred grace-period garbage collector: deletes ONLY retired segments whose
    /// `retired_at_ns + grace_period_ns <= now` AND are not active in the latest manifest.
    /// Deletes objects BEFORE dropping their queue entries from the manifest so a failed
    /// `DeleteObject` (403/503/IO) keeps the entry queued for retry and surfaces an error.
    pub fn gc_retired_segments(&self, grace_period_ns: u64) -> Result<Vec<String>> {
        let Some(base) = self.catalog.load_latest()? else {
            return Ok(Vec::new());
        };
        let now_ns = now_unix_nanos();
        let all_active = base.all_segments(self.store.as_ref())?;
        let active: HashSet<&str> = all_active.iter().map(|s| s.object_key.as_str()).collect();
        let mut eligible = Vec::new();
        for r in &base.retired_segments {
            if !active.contains(r.object_key.as_str())
                && !self.is_object_key_pinned(&r.object_key)
                && r.retired_at_ns.saturating_add(grace_period_ns) <= now_ns
            {
                eligible.push(r.clone());
            }
        }
        if eligible.is_empty() {
            return Ok(Vec::new());
        }

        let mut deleted_keys: HashSet<String> = HashSet::new();
        let mut deleted_list: Vec<String> = Vec::new();
        let mut failed_count = 0usize;
        let mut first_err: Option<String> = None;

        for r in &eligible {
            let tidx_key = crate::storage::fst_index::tidx_key_for_segment_key(&r.object_key);
            let seg_res = match self.store.delete(&r.object_key) {
                Ok(()) | Err(DbError::NotFound(_)) => Ok(()),
                Err(e) => Err(e),
            };
            let tidx_res = match self.store.delete(&tidx_key) {
                Ok(()) | Err(DbError::NotFound(_)) => Ok(()),
                Err(e) => Err(e),
            };
            match (seg_res, tidx_res) {
                (Ok(()), Ok(())) => {
                    self.store.invalidate_cached(&r.object_key);
                    self.store.invalidate_cached(&tidx_key);
                    deleted_keys.insert(r.object_key.clone());
                    deleted_list.push(r.object_key.clone());
                }
                (Err(e), _) | (Ok(()), Err(e)) => {
                    failed_count += 1;
                    if first_err.is_none() {
                        first_err = Some(format!("{}: {e}", r.object_key));
                    }
                }
            }
        }

        if !deleted_keys.is_empty() {
            for _ in 0..4 {
                let Some(cur) = self.catalog.load_latest()? else {
                    break;
                };
                let cur_now_ns = now_unix_nanos();
                let before_len = cur.retired_segments.len();
                let keep_retired: Vec<_> = cur
                    .retired_segments
                    .into_iter()
                    .filter(|r| !deleted_keys.contains(&r.object_key))
                    .collect();
                if keep_retired.len() == before_len {
                    break;
                }
                let next = ObjectStoreManifest {
                    epoch: cur.epoch + 1,
                    parent_epoch: cur.epoch,
                    raft_checkpoint: cur.raft_checkpoint,
                    flushed_lsn: cur.flushed_lsn,
                    next_segment_id: cur.next_segment_id,
                    created_ns: cur_now_ns,
                    writer_id: self.worker_id.clone(),
                    owner_id: Some(cur.owner_id.unwrap_or(cur.writer_id)),
                    commit_nonce: SpanId::new_random().to_hex(),
                    segments: cur.segments,
                    segment_list_refs: cur.segment_list_refs,
                    eval_ssts: cur.eval_ssts,
                    retired_segments: keep_retired,
                    catalog_v3_root_key: cur.catalog_v3_root_key,
                    custom_tables_manifest_key: cur.custom_tables_manifest_key,
                    span_dedup_needed: cur.span_dedup_needed,
                };
                if self.catalog.try_commit(&next)? {
                    break;
                }
            }
        }

        if failed_count > 0 {
            return Err(DbError::Storage(format!(
                "gc_retired_segments: failed to delete {failed_count} retired segment(s) (deleted {}); kept failed entries in manifest queue for retry (first error: {})",
                deleted_list.len(),
                first_err.unwrap_or_default()
            )));
        }
        Ok(deleted_list)
    }

    /// Retry compaction on transient CAS conflicts up to `max_attempts`.
    pub fn compact_with_retry(
        &self,
        max_segments: usize,
        max_rows: usize,
        max_attempts: usize,
    ) -> Result<CompactionReport> {
        let mut last = None;
        for _ in 0..max_attempts.max(1) {
            let rep = self.compact_once(max_segments, max_rows)?;
            if !rep.cas_conflict {
                return Ok(rep);
            }
            last = Some(rep);
        }
        Ok(last.unwrap())
    }
}

// ── Pillar 5: Continuous Online Background Tenant-Partitioned Compactor ────────────────────────

/// Configuration for the continuous online background tenant-partitioned compactor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoTenantCompactorConfig {
    /// Enable background tenant-partitioned compaction and automatic `0xB4 SCOL` score upgrades.
    pub enabled: bool,
    /// Periodic wakeup interval between automatic inspection cycles (default `30s`).
    pub check_interval: Duration,
    /// Minimum mixed-tenant local segments required before triggering a repacking pass (default `2`).
    pub min_mixed_segments: usize,
    /// Minimum accumulated rows for a tenant to be split into its own dedicated tenant-pure `.tseg`
    /// segment (default `50_000`).
    pub tenant_split_threshold_rows: usize,
    /// Automatically compact L0 / legacy non-`0xB4 SCOL` score `.tsst` files into L1 `0xB4 SCOL`
    /// columnar score granules (default `true`).
    pub auto_upgrade_scores_scol: bool,
    /// Hard cap on how many mixed segments are repacked in a single cycle to bound tail I/O (default `16`).
    pub max_segments_per_cycle: usize,
}

impl Default for AutoTenantCompactorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval: Duration::from_secs(30),
            min_mixed_segments: 2,
            tenant_split_threshold_rows: 50_000,
            auto_upgrade_scores_scol: true,
            max_segments_per_cycle: 16,
        }
    }
}

impl AutoTenantCompactorConfig {
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn with_check_interval(mut self, interval: Duration) -> Self {
        self.check_interval = interval.max(Duration::from_millis(1));
        self
    }

    pub fn with_min_mixed_segments(mut self, min_mixed: usize) -> Self {
        self.min_mixed_segments = min_mixed.max(1);
        self
    }

    pub fn with_tenant_split_threshold_rows(mut self, rows: usize) -> Self {
        self.tenant_split_threshold_rows = rows.max(1);
        self
    }

    pub fn with_auto_upgrade_scores_scol(mut self, upgrade: bool) -> Self {
        self.auto_upgrade_scores_scol = upgrade;
        self
    }

    pub fn with_max_segments_per_cycle(mut self, max_segs: usize) -> Self {
        self.max_segments_per_cycle = max_segs.max(1);
        self
    }
}

/// Live atomic telemetry counters for [`AutoTenantCompactorHandle`].
#[derive(Debug, Default)]
pub struct AutoTenantCompactorStats {
    pub cycles_run: AtomicU64,
    pub tenant_compactions_completed: AtomicU64,
    pub segments_repacked: AtomicU64,
    pub score_ssts_upgraded: AtomicU64,
    pub last_cycle_ms: AtomicU64,
    pub errors: AtomicU64,
}

/// Plain-value snapshot of [`AutoTenantCompactorStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoTenantCompactorStatsSnapshot {
    pub cycles_run: u64,
    pub tenant_compactions_completed: u64,
    pub segments_repacked: u64,
    pub score_ssts_upgraded: u64,
    pub last_cycle_ms: u64,
    pub errors: u64,
}

impl AutoTenantCompactorStats {
    pub fn snapshot(&self) -> AutoTenantCompactorStatsSnapshot {
        AutoTenantCompactorStatsSnapshot {
            cycles_run: self.cycles_run.load(Ordering::Relaxed),
            tenant_compactions_completed: self
                .tenant_compactions_completed
                .load(Ordering::Relaxed),
            segments_repacked: self.segments_repacked.load(Ordering::Relaxed),
            score_ssts_upgraded: self.score_ssts_upgraded.load(Ordering::Relaxed),
            last_cycle_ms: self.last_cycle_ms.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Detailed result of one [`run_auto_compaction_pass`] execution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutoCompactionPassResult {
    pub mixed_segments_detected: usize,
    pub segments_repacked: usize,
    pub output_segments_created: usize,
    pub tenant_pure_segments_created: usize,
    pub rows_repacked: usize,
    pub score_ssts_upgraded: usize,
    pub did_work: bool,
    pub duration_ms: u64,
}

/// Off-lock tenant-partitioned compaction artifact built without holding any `ColumnarStore` write lock.
///
struct ReplacedSegmentMeta {
    segment_id: u64,
    path: PathBuf,
    row_count: u32,
    deleted_rows: u64,
    non_lww_tdv_revision: u64,
}

/// Call [`PlannedTenantRepack::commit_to_columnar_store`] under a brief write lock to validate no
/// concurrent non-LWW soft-deletes/compactions raced on the input segments (while carrying forward
/// concurrent LWW supersession `.tdv` deltas), publish new segments to `MANIFEST`, and retire
/// replaced segments safely via refcounted `SegmentDropGuard` (zero reader stalls!).
pub struct PlannedTenantRepack {
    /// Input `(segment_id, deleted_row_count_snapshot)` verified before atomic commit.
    pub replaced_segments: Vec<(u64, u64)>,
    /// Newly written tenant-pure / tenant-sorted segments ready to register.
    pub new_segments: Vec<ColumnarSegment>,
    pub max_lsn: u64,
    pub rows_repacked: usize,
    pub tenant_pure_segments_created: usize,
    pub(crate) superseded_refs: Vec<crate::model::ids::Hash256>,
    replaced_meta: Vec<ReplacedSegmentMeta>,
    row_sources: Vec<Vec<(u64, u32)>>,
}

impl PlannedTenantRepack {
    /// Remove all newly built `.tseg`, `.tidx`, and `.tdv` files from disk (e.g. if optimistic validation failed).
    pub fn cleanup_files(self) {
        for seg in self.new_segments {
            let p = seg.path.clone();
            drop(seg);
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
            let _ = fs::remove_file(crate::storage::deletion_vec::tdv_path_for_segment(&p));
            let _ = fs::remove_file(crate::storage::deletion_vec::staged_tdv_path_for_segment(&p));
        }
    }

    /// Optimistically validate that all `replaced_segments` are still live with unchanged non-LWW
    /// `.tdv` state (carrying forward concurrent LWW `.tdv` deltas onto staged outputs), commit
    /// every new segment to `store`, and retire replaced segments safely via `swap_segments`
    /// (deferred unlink on last reader `Arc` drop).
    ///
    /// Returns `Ok(true)` if swapped cleanly, or `Ok(false)` if a concurrent modification raced
    /// (cleaning up all temporary built segment files automatically).
    pub fn commit_to_columnar_store(self, store: &mut ColumnarStore) -> Result<bool> {
        self.commit_to_columnar_store_with_pin_check(store, |_| false)
    }

    /// Optimistically validate that all `replaced_segments` are still live, unpinned by any
    /// active CoW branch (`!is_pinned(old_id)`), and unchanged except for monotonic LWW `.tdv`
    /// deltas before carrying forward any LWW `.tdv` deltas, committing new segments, and
    /// retiring replaced segments.
    pub fn commit_to_columnar_store_with_pin_check<F>(
        self,
        store: &mut ColumnarStore,
        is_pinned: F,
    ) -> Result<bool>
    where
        F: Fn(u64) -> bool,
    {
        let delta_per_out: Option<Vec<Vec<u32>>> = {
            let mut lww_mutated: HashMap<u64, &ColumnarSegment> = HashMap::new();
            let mut valid = true;
            for meta in &self.replaced_meta {
                if is_pinned(meta.segment_id) {
                    valid = false;
                    break;
                }
                let Some(cur) = store
                    .segments
                    .iter()
                    .find(|s| s.zonemap.segment_id == meta.segment_id)
                else {
                    valid = false;
                    break;
                };
                if cur.is_remote()
                    || cur.path != meta.path
                    || cur.zonemap.row_count != meta.row_count
                    || cur.non_lww_tdv_revision() != meta.non_lww_tdv_revision
                    || cur.deleted_row_count() < meta.deleted_rows
                {
                    valid = false;
                    break;
                }
                if cur.deleted_row_count() > meta.deleted_rows {
                    lww_mutated.insert(meta.segment_id, cur.as_ref());
                }
            }
            if !valid {
                None
            } else if lww_mutated.is_empty() {
                Some(Vec::new())
            } else {
                let mut deltas = Vec::with_capacity(self.row_sources.len());
                for sources in &self.row_sources {
                    let mut rows = Vec::new();
                    for (out_row, &(src_seg_id, src_row)) in sources.iter().enumerate() {
                        if let Some(cur_seg) = lww_mutated.get(&src_seg_id)
                            && cur_seg.is_row_deleted(src_row as usize)
                        {
                            rows.push(out_row as u32);
                        }
                    }
                    deltas.push(rows);
                }
                Some(deltas)
            }
        };

        let Some(delta_per_out) = delta_per_out else {
            self.cleanup_files();
            return Ok(false);
        };

        let Self {
            replaced_segments,
            new_segments,
            max_lsn,
            ..
        } = self;

        let kept_new_segments = if delta_per_out.is_empty() {
            new_segments
        } else {
            let mut kept = Vec::with_capacity(new_segments.len());
            let mut to_cleanup = Vec::new();
            let mut apply_err: Option<DbError> = None;
            for (mut seg, delta_rows) in new_segments.into_iter().zip(delta_per_out) {
                if apply_err.is_some() {
                    to_cleanup.push(seg);
                    continue;
                }
                if delta_rows.is_empty() {
                    kept.push(seg);
                } else if delta_rows.len() as u64 >= seg.zonemap.row_count as u64 {
                    to_cleanup.push(seg);
                } else {
                    match seg.stage_lww_superseded_rows(&delta_rows) {
                        Ok(_) => kept.push(seg),
                        Err(e) => {
                            to_cleanup.push(seg);
                            apply_err = Some(e);
                        }
                    }
                }
            }
            if let Some(e) = apply_err {
                for seg in kept.into_iter().chain(to_cleanup) {
                    let p = seg.path.clone();
                    drop(seg);
                    let _ = fs::remove_file(&p);
                    let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
                    let _ = fs::remove_file(crate::storage::deletion_vec::tdv_path_for_segment(&p));
                    let _ = fs::remove_file(
                        crate::storage::deletion_vec::staged_tdv_path_for_segment(&p),
                    );
                }
                return Err(e);
            }
            for seg in to_cleanup {
                let p = seg.path.clone();
                drop(seg);
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
                let _ = fs::remove_file(crate::storage::deletion_vec::tdv_path_for_segment(&p));
                let _ = fs::remove_file(
                    crate::storage::deletion_vec::staged_tdv_path_for_segment(&p),
                );
            }
            kept
        };

        let remove_ids: Vec<u64> = replaced_segments.iter().map(|(id, _)| *id).collect();
        let new_paths: Vec<PathBuf> = kept_new_segments.iter().map(|s| s.path.clone()).collect();
        if let Err(e) = store.swap_segments(kept_new_segments, &remove_ids, max_lsn) {
            for p in new_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
                let _ = fs::remove_file(crate::storage::deletion_vec::tdv_path_for_segment(&p));
                let _ = fs::remove_file(
                    crate::storage::deletion_vec::staged_tdv_path_for_segment(&p),
                );
            }
            return Err(e);
        }
        Ok(true)
    }
}

/// Returns `true` when `seg` is a local segment containing live spans from `> 1` distinct primary
/// tenant (`project_id`, falling back to `org_id` / `workspace_id`).
///
/// Uses zero-I/O `SegmentZoneMap` pruning on already tenant-pure and untagged segments, verifying
/// distinct primary tenants on multi-project candidates so segments carrying both `project_id` and
/// a shared `org_id` for a single tenant never trigger false-positive re-compaction loops!
pub fn is_mixed_tenant_segment(seg: &ColumnarSegment) -> bool {
    if seg.is_remote() || seg.live_row_count() == 0 {
        return false;
    }
    match &seg.zonemap.exact_projects {
        Some(exact) if exact.len() <= 1 => return false,
        None if seg.zonemap.project_bloom.is_none() => return false,
        _ => {}
    }
    match extract_primary_tenant_rows(seg) {
        Ok(by_tenant) => by_tenant.len() > 1,
        Err(_) => false,
    }
}

/// Select up to `config.max_segments_per_cycle` local mixed-tenant segments ordered by
/// `segment_id ASC` for monotonic LWW compaction; returns empty if fewer than `min_mixed_segments`.
pub fn select_mixed_segments_for_cycle(
    segments: &[Arc<ColumnarSegment>],
    config: &AutoTenantCompactorConfig,
) -> Vec<Arc<ColumnarSegment>> {
    select_mixed_segments_for_cycle_with_pin_check(segments, config, |_| false)
}

/// Same as [`select_mixed_segments_for_cycle`] while skipping any immutable segment pinned by
/// an active Copy-on-Write branch (`is_pinned(segment_id) == true`).
pub fn select_mixed_segments_for_cycle_with_pin_check<F>(
    segments: &[Arc<ColumnarSegment>],
    config: &AutoTenantCompactorConfig,
    is_pinned: F,
) -> Vec<Arc<ColumnarSegment>>
where
    F: Fn(u64) -> bool,
{
    select_mixed_segments_for_cycle_with_pin_check_and_barriers(segments, config, is_pinned, &[])
}

pub(crate) fn select_mixed_segments_for_cycle_with_pin_check_and_barriers<F>(
    segments: &[Arc<ColumnarSegment>],
    config: &AutoTenantCompactorConfig,
    is_pinned: F,
    watermark_barriers: &[u64],
) -> Vec<Arc<ColumnarSegment>>
where
    F: Fn(u64) -> bool,
{
    let min_req = config.min_mixed_segments.max(1);
    let mut by_bucket: std::collections::BTreeMap<usize, Vec<Arc<ColumnarSegment>>> =
        std::collections::BTreeMap::new();
    for s in segments {
        if !is_pinned(s.zonemap.segment_id)
            && is_mixed_tenant_segment(s)
            && let Some(bucket) = crate::storage::columnar_seg::segment_watermark_bucket(
                s.zonemap.min_lsn,
                s.zonemap.max_lsn,
                watermark_barriers,
            )
        {
            by_bucket.entry(bucket).or_default().push(s.clone());
        }
    }
    for (_, mut mixed) in by_bucket {
        if mixed.len() >= min_req {
            mixed.sort_by_key(|s| s.zonemap.segment_id);
            mixed.truncate(config.max_segments_per_cycle.max(1));
            return mixed;
        }
    }
    Vec::new()
}

/// Bounded-memory local compaction of unpinned hot `.tseg` segments that guarantees ZERO segments
/// pinned by any live CoW branch (`is_pinned(seg_id) == true`) are ever replaced or unlinked.
pub fn compact_local_unpinned_segments<F>(
    columnar: &mut ColumnarStore,
    merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    is_pinned: F,
) -> Result<usize>
where
    F: Fn(u64) -> bool,
{
    compact_local_unpinned_segments_with_barriers(columnar, merkle_handle, is_pinned, &[])
}

pub(crate) fn compact_local_unpinned_segments_with_barriers<F>(
    columnar: &mut ColumnarStore,
    merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    is_pinned: F,
    watermark_barriers: &[u64],
) -> Result<usize>
where
    F: Fn(u64) -> bool,
{
    const MAX_SPANS_PER_COMPACTED_SEG: usize = 131_072;
    const MAX_SPANS_PER_COMPACTION_BATCH: usize = 262_144;
    const MAX_DISK_BYTES_PER_COMPACTED_SEG: u64 = 96 * 1024 * 1024;
    let tidx_batch_budget =
        (crate::storage::fst_index::max_tidx_file_bytes() / 4).saturating_mul(3).max(1);
    let seg_tidx_bytes = |s: &ColumnarSegment| -> u64 {
        std::fs::metadata(crate::storage::fst_index::tidx_path_for_segment(&s.path))
            .map(|m| m.len())
            .unwrap_or(0)
    };

    let snapshot = columnar.snapshot_segments();
    let total_segments_before = snapshot.len();
    let has_pending_cold = columnar.has_pending_cold();
    let mut by_bucket: std::collections::BTreeMap<usize, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (idx, s) in snapshot.iter().enumerate() {
        if !s.is_cold_remote()
            && !is_pinned(s.zonemap.segment_id)
            && (s.zonemap.row_count as usize) < MAX_SPANS_PER_COMPACTED_SEG
            && s.file_size_bytes < MAX_DISK_BYTES_PER_COMPACTED_SEG
            && seg_tidx_bytes(s) < tidx_batch_budget
            && let Some(bucket) = crate::storage::columnar_seg::segment_watermark_bucket(
                s.zonemap.min_lsn,
                s.zonemap.max_lsn,
                watermark_barriers,
            )
        {
            by_bucket.entry(bucket).or_default().push(idx);
        }
    }
    if by_bucket.values().all(|v| v.len() <= 1) {
        return Ok(0);
    }

    let mut batches: Vec<Vec<usize>> = Vec::new();
    for (_, small_hot_indices) in by_bucket {
        let mut curr_batch: Vec<usize> = Vec::new();
        let mut curr_rows = 0usize;
        let mut curr_bytes = 0u64;
        let mut curr_tidx_bytes = 0u64;
        for idx in small_hot_indices {
            let rc = snapshot[idx].zonemap.row_count as usize;
            let sz = snapshot[idx].file_size_bytes;
            let tidx_sz = seg_tidx_bytes(&snapshot[idx]);
            if !curr_batch.is_empty()
                && (curr_rows + rc > MAX_SPANS_PER_COMPACTION_BATCH
                    || curr_bytes.saturating_add(sz) > MAX_DISK_BYTES_PER_COMPACTED_SEG
                    || curr_tidx_bytes.saturating_add(tidx_sz) > tidx_batch_budget)
            {
                batches.push(std::mem::take(&mut curr_batch));
                curr_rows = 0;
                curr_bytes = 0;
                curr_tidx_bytes = 0;
            }
            curr_batch.push(idx);
            curr_rows += rc;
            curr_bytes = curr_bytes.saturating_add(sz);
            curr_tidx_bytes = curr_tidx_bytes.saturating_add(tidx_sz);
        }
        if !curr_batch.is_empty() {
            batches.push(curr_batch);
        }
    }
    let active_batches: Vec<Vec<usize>> = batches.into_iter().filter(|b| b.len() >= 2).collect();
    if active_batches.is_empty() {
        return Ok(0);
    }

    let out_dir = columnar.dir().to_path_buf();
    let key_ring = columnar.key_ring_clone();
    let compression_profile = columnar.compression_profile();
    let mut new_segs: Vec<ColumnarSegment> = Vec::new();
    let mut created_paths: Vec<PathBuf> = Vec::new();
    let mut remove_ids: Vec<u64> = Vec::new();
    let mut max_lsn_overall = 0u64;
    let mut compacted_count = 0usize;

    let build_res: Result<()> = (|| {
        for batch in &active_batches {
            let mut ordered_batch = batch.clone();
            ordered_batch.sort_by_key(|&idx| snapshot[idx].zonemap.segment_id);
            let retain_tombstones =
                ordered_batch.len() < total_segments_before || has_pending_cold;

            let mut merged: HashMap<SpanLwwKey, SpanLwwMerger> = HashMap::new();
            let mut min_lsn = u64::MAX;
            let mut max_lsn = 0u64;
            let mut next_rank = 0usize;
            for &idx in &ordered_batch {
                let seg = &snapshot[idx];
                min_lsn = min_lsn.min(seg.zonemap.min_lsn);
                max_lsn = max_lsn.max(seg.zonemap.max_lsn);
                max_lsn_overall = max_lsn_overall.max(seg.zonemap.max_lsn);
                for sp in seg.read_all_spans()? {
                    let key = sp.lww_key();
                    let ver = sp.lww_version();
                    let del = sp.is_lww_deleted();
                    let rank = next_rank;
                    next_rank += 1;
                    match merged.entry(key) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(SpanLwwMerger::new(ver, del, rank as u128, sp));
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            o.get_mut().push(ver, del, rank as u128, sp);
                        }
                    }
                }
                remove_ids.push(seg.zonemap.segment_id);
                compacted_count += 1;
            }
            if merged.is_empty() {
                continue;
            }
            let mut spans: Vec<Span> = merged
                .into_values()
                .filter_map(|merger| {
                    let (_, del, _, sp) = merger.finalize();
                    if del {
                        if retain_tombstones {
                            Some(sp.compact_tombstone_copy())
                        } else {
                            None
                        }
                    } else {
                        Some(sp)
                    }
                })
                .collect();
            if spans.is_empty() {
                continue;
            }
            let mut trace_proj: HashMap<TraceId, String> =
                HashMap::with_capacity(spans.len() / 4 + 1);
            for s in &spans {
                let pk = compact_span_tenant_tuple(s).0;
                if !pk.is_empty() {
                    trace_proj
                        .entry(s.trace_id)
                        .or_insert_with(|| pk.to_string());
                }
            }
            spans.sort_by(|a, b| {
                let pa = trace_proj.get(&a.trace_id).map(|s| s.as_str()).unwrap_or("");
                let pb = trace_proj.get(&b.trace_id).map(|s| s.as_str()).unwrap_or("");
                pa.cmp(pb)
                    .then_with(|| a.trace_id.cmp(&b.trace_id))
                    .then_with(|| a.start_ns.cmp(&b.start_ns))
                    .then_with(|| a.span_id.cmp(&b.span_id))
            });
            for chunk in spans.chunks(MAX_SPANS_PER_COMPACTED_SEG) {
                let segs = ColumnarSegment::write_bounded_segments(
                    &out_dir,
                    min_lsn,
                    max_lsn,
                    chunk,
                    key_ring.clone(),
                    merkle_handle,
                    compression_profile,
                    || Ok(Some(columnar.reserve_offlock_flush_slot())),
                )?;
                for new_seg in segs {
                    created_paths.push(new_seg.path.clone());
                    new_segs.push(new_seg);
                }
            }
        }
        Ok(())
    })();

    if let Err(e) = build_res {
        drop(new_segs);
        for p in created_paths {
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
        }
        return Err(e);
    }

    drop(snapshot);
    // Re-check `!is_pinned(id)` immediately before swapping so any segment pinned concurrently
    // by a `CREATE BRANCH` during off-lock compaction is NEVER unlinked!
    if remove_ids.iter().any(|&id| is_pinned(id)) {
        drop(new_segs);
        for p in created_paths {
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
        }
        return Ok(0);
    }
    if let Err(e) = columnar.swap_segments(new_segs, &remove_ids, max_lsn_overall) {
        for p in created_paths {
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
        }
        return Err(e);
    }
    Ok(compacted_count)
}

/// Tenant-partitioned compaction restricted strictly to unpinned local `.tseg` segments so
/// CoW branch-pinned immutable segments are never replaced or deleted.
pub fn compact_local_tenant_partitioned_unpinned<F>(
    columnar: &mut ColumnarStore,
    merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    target_rows: usize,
    is_pinned: F,
) -> Result<usize>
where
    F: Fn(u64) -> bool,
{
    Ok(compact_local_tenant_partitioned_unpinned_with_reclaim_and_barriers(
        columnar,
        merkle_handle,
        target_rows,
        is_pinned,
        &[],
    )?
    .0)
}

pub(crate) fn compact_local_tenant_partitioned_unpinned_with_reclaim_and_barriers<F>(
    columnar: &mut ColumnarStore,
    merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    target_rows: usize,
    is_pinned: F,
    watermark_barriers: &[u64],
) -> Result<(usize, Vec<crate::model::ids::Hash256>)>
where
    F: Fn(u64) -> bool,
{
    let snapshot = columnar.snapshot_segments();
    // Detached pending cold segments may hold older versions of keys tombstoned locally;
    // inflate `total_segs` so `build_tenant_repack_offlock` keeps `retain_tombstones == true`.
    let total_segs = snapshot.len() + usize::from(columnar.has_pending_cold());
    let mut by_bucket: std::collections::BTreeMap<usize, Vec<Arc<ColumnarSegment>>> =
        std::collections::BTreeMap::new();
    for s in &snapshot {
        if !s.is_cold_remote()
            && !is_pinned(s.zonemap.segment_id)
            && let Some(bucket) = crate::storage::columnar_seg::segment_watermark_bucket(
                s.zonemap.min_lsn,
                s.zonemap.max_lsn,
                watermark_barriers,
            )
        {
            by_bucket.entry(bucket).or_default().push(s.clone());
        }
    }
    drop(snapshot);
    let mut total_repacked = 0usize;
    let mut all_superseded = Vec::new();
    let force_keep_tombstones = by_bucket.len() > 1 || watermark_barriers.iter().any(|&w| w > 0);
    let total_arg = if force_keep_tombstones {
        usize::MAX
    } else {
        total_segs
    };
    for (_, mut unpinned) in by_bucket {
        if unpinned.is_empty() {
            continue;
        }
        unpinned.sort_by_key(|s| s.zonemap.segment_id);
        let cfg = AutoTenantCompactorConfig::default()
            .with_min_mixed_segments(1)
            .with_tenant_split_threshold_rows(target_rows.clamp(16_384, 524_288))
            .with_max_segments_per_cycle(unpinned.len().max(1));
        let out_dir = columnar.dir().to_path_buf();
        let key_ring = columnar.key_ring_clone();
        let compression_profile = columnar.compression_profile();
        let Some(mut plan) = build_tenant_repack_offlock_with_profile(
            &unpinned,
            total_arg,
            &out_dir,
            &cfg,
            key_ring,
            merkle_handle,
            compression_profile,
            || Ok(columnar.reserve_offlock_flush_slot()),
        )?
        else {
            continue;
        };
        let in_cnt = plan.replaced_segments.len();
        let superseded_refs = std::mem::take(&mut plan.superseded_refs);
        drop(unpinned);
        if plan.commit_to_columnar_store_with_pin_check(columnar, &is_pinned)? {
            total_repacked = total_repacked.saturating_add(in_cnt);
            all_superseded.extend(superseded_refs);
        }
    }
    Ok((total_repacked, all_superseded))
}

fn fill_tenant_attr_column(
    col: &crate::storage::attr_store::DecodedAttrColumn,
    n: usize,
    seg: &ColumnarSegment,
    out: &mut [Option<String>],
) {
    use crate::storage::attr_store::DecodedAttrColRepr;
    match &col.repr {
        DecodedAttrColRepr::DictStr {
            row_ids,
            dict,
            val_ids,
        } => {
            for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                let ri = r as usize;
                if ri < n && out[ri].is_none() && !seg.is_row_deleted(ri) {
                    let s = dict.get(vid as usize).map_or("", String::as_str).trim();
                    if !s.is_empty() {
                        out[ri] = Some(s.to_string());
                    }
                }
            }
        }
        DecodedAttrColRepr::DictStrRle {
            row_ids,
            dict,
            run_ids,
            run_ends,
        } => {
            let mut ps = 0usize;
            for (&vid, &pe_u32) in run_ids.iter().zip(run_ends.iter()) {
                let pe = (pe_u32 as usize).min(row_ids.len());
                let s = dict.get(vid as usize).map_or("", String::as_str).trim();
                if !s.is_empty() {
                    for &r in &row_ids[ps..pe] {
                        let ri = r as usize;
                        if ri < n && out[ri].is_none() && !seg.is_row_deleted(ri) {
                            out[ri] = Some(s.to_string());
                        }
                    }
                }
                ps = pe;
            }
        }
        DecodedAttrColRepr::DirectStr { row_ids, vals } => {
            for (&r, val) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                let trimmed = val.trim();
                if ri < n && out[ri].is_none() && !seg.is_row_deleted(ri) && !trimmed.is_empty() {
                    out[ri] = Some(trimmed.to_string());
                }
            }
        }
        DecodedAttrColRepr::FsstStr { row_ids, col: fcol } => {
            for (pos, &r) in row_ids.iter().enumerate() {
                let ri = r as usize;
                if ri < n && out[ri].is_none() && !seg.is_row_deleted(ri) {
                    let s = fcol.decompress_slice_to_string(fcol.compressed_slice(pos));
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out[ri] = Some(trimmed.to_string());
                    }
                }
            }
        }
        DecodedAttrColRepr::Ints { row_ids, vals } => {
            for (&r, &val) in row_ids.iter().zip(vals.iter()) {
                let ri = r as usize;
                if ri < n && out[ri].is_none() && !seg.is_row_deleted(ri) {
                    out[ri] = Some(val.to_string());
                }
            }
        }
        _ => {
            for (ri, slot) in out.iter_mut().enumerate().take(n) {
                if slot.is_some() || seg.is_row_deleted(ri) {
                    continue;
                }
                match col.get_row(ri as u32) {
                    Some(JsonValue::String(s)) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            *slot = Some(trimmed.to_string());
                        }
                    }
                    Some(JsonValue::Int(i)) => *slot = Some(i.to_string()),
                    _ => {}
                }
            }
        }
    }
}

fn extract_primary_tenant_rows(seg: &ColumnarSegment) -> Result<HashMap<String, Vec<u32>>> {
    let n = seg.zonemap.row_count as usize;
    if n == 0 || seg.live_row_count() == 0 {
        return Ok(HashMap::new());
    }
    // Canonical `Span::lww_tenant_scope()` precedence so identical `SpanLwwKey`s NEVER split
    // across tenant compaction groups (`[T0-2]`, `TRA-13`).
    let keys = [
        ATTR_RLS_TENANT_SCOPE.to_string(),
        "project_id".to_string(),
        "tenant_id".to_string(),
        "org_id".to_string(),
        "workspace_id".to_string(),
    ];
    let attrs = seg.read_shredded_attributes(&keys)?;
    let mut row_tenant: Vec<Option<String>> = vec![None; n];
    for k in &keys {
        if let Some(col) = attrs.get(k) {
            fill_tenant_attr_column(col, n, seg, &mut row_tenant);
        }
    }
    let mut by_tenant: HashMap<String, Vec<u32>> = HashMap::new();
    for (ri, t_opt) in row_tenant.into_iter().enumerate() {
        if seg.is_row_deleted(ri) {
            continue;
        }
        by_tenant
            .entry(t_opt.unwrap_or_default())
            .or_default()
            .push(ri as u32);
    }
    Ok(by_tenant)
}

fn compact_span_tenant_tuple(s: &Span) -> (&str, &str, &str, &str) {
    let get = |k: &str| {
        s.attributes
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
    };
    let proj = get("project_id");
    let tenant = get("tenant_id");
    let org = get("org_id");
    let ws = get("workspace_id");
    let cust = get("customer_id");
    let primary = if !proj.is_empty() {
        proj
    } else if !tenant.is_empty() {
        tenant
    } else if !org.is_empty() {
        org
    } else {
        ws
    };
    (primary, org, ws, cust)
}

/// Build tenant-pure / tenant-partitioned replacement `.tseg` segments 100% OFF-LOCK from a
/// snapshot of mixed segments (`selected`, sorted by `segment_id ASC`).
///
/// `reserve_slot` is invoked briefly only when allocating a new `(segment_id, allow_mmap)` slot
/// for each output segment, allowing callers (such as `engine.rs`) to perform all reading, LWW
/// deduplication, sorting, compression, and disk writes without blocking concurrent readers!
#[allow(clippy::too_many_arguments)]
pub fn build_tenant_repack_offlock<F>(
    selected: &[Arc<ColumnarSegment>],
    total_store_segments: usize,
    output_dir: &Path,
    config: &AutoTenantCompactorConfig,
    key_ring: Option<KeyRing>,
    merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    reserve_slot: F,
) -> Result<Option<PlannedTenantRepack>>
where
    F: FnMut() -> Result<(u64, bool)>,
{
    build_tenant_repack_offlock_with_profile(
        selected,
        total_store_segments,
        output_dir,
        config,
        key_ring,
        merkle_handle,
        crate::codec::compress::CompressionProfile::Balanced,
        reserve_slot,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_tenant_repack_offlock_with_profile<F>(
    selected: &[Arc<ColumnarSegment>],
    total_store_segments: usize,
    output_dir: &Path,
    config: &AutoTenantCompactorConfig,
    key_ring: Option<KeyRing>,
    merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
    compression_profile: crate::codec::compress::CompressionProfile,
    mut reserve_slot: F,
) -> Result<Option<PlannedTenantRepack>>
where
    F: FnMut() -> Result<(u64, bool)>,
{
    if selected.is_empty() {
        return Ok(None);
    }
    // Off-lock repacks NEVER hold `lock_for_lww_clear_decision` and cannot guarantee empty
    // memtables or absence of concurrent flushes / cold-attach races, so ALWAYS retain winning
    // compact tombstones (only foreground `compact`/`reconcile_lww_full` may drop tombstones!).
    let _ = total_store_segments;
    let retain_tombstones = true;
    let dedicated_thresh = config.tenant_split_threshold_rows.max(1);
    let target_rows = config
        .tenant_split_threshold_rows
        .clamp(16_384, 524_288);

    // Pass 1: Discover `(tenant -> [(seg_idx, live_row_ids)])` without hydrating full spans.
    let mut tenant_rows_by_seg: BTreeMap<String, Vec<(usize, Vec<u32>)>> = BTreeMap::new();
    let mut tenant_total_rows: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_live_rows = 0usize;

    for (seg_idx, seg) in selected.iter().enumerate() {
        let local_map = extract_primary_tenant_rows(seg)?;
        for (tid, rids) in local_map {
            if rids.is_empty() {
                continue;
            }
            total_live_rows = total_live_rows.saturating_add(rids.len());
            *tenant_total_rows.entry(tid.clone()).or_insert(0) += rids.len();
            tenant_rows_by_seg
                .entry(tid)
                .or_default()
                .push((seg_idx, rids));
        }
    }
    if tenant_total_rows.is_empty() {
        return Ok(None);
    }

    // Convergence guard: only repack when splitting a tenant into its own pure segment,
    // consolidating a tenant fragmented across >= 2 segments, or shrinking total segment count!
    let has_splittable_tenant = tenant_total_rows
        .iter()
        .any(|(tid, &cnt)| !tid.is_empty() && cnt >= dedicated_thresh);
    let has_fragmented_tenant = tenant_rows_by_seg.values().any(|segs| segs.len() >= 2);
    let can_shrink_segments = selected.len() >= 2 && total_live_rows <= target_rows;
    if !has_splittable_tenant && !has_fragmented_tenant && !can_shrink_segments {
        return Ok(None);
    }

    // Partition tenants into dedicated tenant-pure groups vs packed small-tenant groups.
    let mut groups: Vec<(bool, Vec<String>)> = Vec::new();
    let mut small_group: Vec<String> = Vec::new();
    let mut small_rows = 0usize;
    for (tid, &cnt) in &tenant_total_rows {
        if !tid.is_empty() && cnt >= dedicated_thresh {
            groups.push((true, vec![tid.clone()]));
        } else {
            if !small_group.is_empty() && small_rows.saturating_add(cnt) > target_rows {
                let is_pure = small_group.len() == 1;
                groups.push((is_pure, std::mem::take(&mut small_group)));
                small_rows = 0;
            }
            small_group.push(tid.clone());
            small_rows = small_rows.saturating_add(cnt);
        }
    }
    if !small_group.is_empty() {
        let is_pure = small_group.len() == 1;
        groups.push((is_pure, small_group));
    }

    let min_lsn = selected
        .iter()
        .map(|s| s.zonemap.min_lsn)
        .min()
        .unwrap_or(0);
    let max_lsn = selected
        .iter()
        .map(|s| s.zonemap.max_lsn)
        .max()
        .unwrap_or(0);
    let replaced_segments: Vec<(u64, u64)> = selected
        .iter()
        .map(|s| (s.zonemap.segment_id, s.deleted_row_count()))
        .collect();
    let replaced_meta: Vec<ReplacedSegmentMeta> = selected
        .iter()
        .map(|s| ReplacedSegmentMeta {
            segment_id: s.zonemap.segment_id,
            path: s.path.clone(),
            row_count: s.zonemap.row_count,
            deleted_rows: s.deleted_row_count(),
            non_lww_tdv_revision: s.non_lww_tdv_revision(),
        })
        .collect();

    let mut new_segments: Vec<ColumnarSegment> = Vec::new();
    let mut row_sources: Vec<Vec<(u64, u32)>> = Vec::new();
    let mut created_paths: Vec<PathBuf> = Vec::new();
    let mut rows_repacked = 0usize;
    let mut tenant_pure_segments_created = 0usize;

    let mut superseded_refs: Vec<crate::model::ids::Hash256> = Vec::new();
    let build_res: Result<()> = (|| {
        // P1-4: Global cross-group LWW reconciliation across ALL selected segments BEFORE
        // partitioning into tenant groups, so a tombstone in group `""` (or a migrated tenant)
        // ALWAYS suppresses an older live span with the same `SpanLwwKey` in another tenant group!
        let mut ordered_selected: Vec<(u64, usize)> = selected
            .iter()
            .enumerate()
            .map(|(i, s)| (s.zonemap.segment_id, i))
            .collect();
        ordered_selected.sort_by_key(|&(sid, _)| sid);

        let mut global_lww: HashMap<SpanLwwKey, (u64, bool, usize, bool)> = HashMap::new();
        let mut global_rank = 0usize;
        for &(_, seg_idx) in &ordered_selected {
            let seg = &selected[seg_idx];
            let live_rows = seg.zonemap.row_count;
            let all_rids: Vec<u32> = (0..live_rows)
                .filter(|&r| !seg.is_row_deleted(r as usize))
                .collect();
            for chunk_rids in all_rids.chunks(8_192) {
                let spans = seg.read_spans_at_rows(chunk_rids)?;
                for sp in spans {
                    global_rank += 1;
                    let k = sp.lww_key();
                    let v = sp.lww_version();
                    let del = sp.is_lww_deleted();
                    let is_partial = !del && sp.has_incomplete_partial_mask();
                    match global_lww.get_mut(&k) {
                        Some((ev, edel, erank, epartial)) => {
                            if lww_winner_replaces(*ev, *edel, *erank, v, del, global_rank) {
                                *ev = v;
                                *edel = del;
                                *erank = global_rank;
                                *epartial = is_partial;
                            }
                        }
                        None => {
                            global_lww.insert(k, (v, del, global_rank, is_partial));
                        }
                    }
                }
            }
        }

        // Resolve keys whose global winner is a partial span across ALL selected segments BEFORE
        // per-group LWW suppression so older versions (in earlier segments or tenant groups) are
        // folded in strictly version-DESC order instead of being dropped!
        let partial_winner_keys: HashSet<SpanLwwKey> = global_lww
            .iter()
            .filter(|&(_, &(_, del, _, is_p))| !del && is_p)
            .map(|(k, _)| k.clone())
            .collect();
        let mut resolved_repack_partials: HashMap<SpanLwwKey, Span> = HashMap::new();
        if !partial_winner_keys.is_empty() {
            let mut partial_mergers: HashMap<SpanLwwKey, SpanLwwMerger> =
                HashMap::with_capacity(partial_winner_keys.len());
            let mut p_rank = 0usize;
            for &(_, seg_idx) in &ordered_selected {
                let seg = &selected[seg_idx];
                let live_rows = seg.zonemap.row_count;
                let all_rids: Vec<u32> = (0..live_rows)
                    .filter(|&r| !seg.is_row_deleted(r as usize))
                    .collect();
                for chunk_rids in all_rids.chunks(8_192) {
                    let spans = seg.read_spans_at_rows(chunk_rids)?;
                    for sp in spans {
                        p_rank += 1;
                        let k = sp.lww_key();
                        if !partial_winner_keys.contains(&k) {
                            continue;
                        }
                        let v = sp.lww_version();
                        let del = sp.is_lww_deleted();
                        match partial_mergers.get_mut(&k) {
                            Some(m) => {
                                m.push_tracking_refs(v, del, p_rank as u128, sp, &mut superseded_refs);
                            }
                            None => {
                                partial_mergers.insert(k, SpanLwwMerger::new(v, del, p_rank as u128, sp));
                            }
                        }
                    }
                }
            }
            for (k, m) in partial_mergers {
                let (_, del, _, merged_sp) =
                    m.finalize_with_superseded_refs(&mut superseded_refs);
                if !del {
                    resolved_repack_partials.insert(k, merged_sp);
                }
            }
        }

        for (is_dedicated_pure, group_tids) in &groups {
            let mut per_seg_rids: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
            for tid in group_tids {
                if let Some(entries) = tenant_rows_by_seg.get(tid) {
                    for (seg_idx, rids) in entries {
                        per_seg_rids
                            .entry(*seg_idx)
                            .or_default()
                            .extend_from_slice(rids);
                    }
                }
            }
            if per_seg_rids.is_empty() {
                continue;
            }

            let mut ordered_seg_rids: Vec<(u64, usize, Vec<u32>)> = per_seg_rids
                .into_iter()
                .map(|(idx, mut rids)| {
                    rids.sort_unstable();
                    rids.dedup();
                    (selected[idx].zonemap.segment_id, idx, rids)
                })
                .collect();
            ordered_seg_rids.sort_by_key(|&(sid, _, _)| sid);

            struct RepackMergedRow {
                merger: SpanLwwMerger,
                source: (u64, u32),
            }
            let mut merged: HashMap<SpanLwwKey, RepackMergedRow> = HashMap::new();
            let mut rank = 0usize;
            for &(src_seg_id, seg_idx, ref rids) in &ordered_seg_rids {
                let seg = &selected[seg_idx];
                for chunk_rids in rids.chunks(8_192) {
                    let live_chunk: Vec<usize> = chunk_rids.iter().map(|&r| r as usize).collect();
                    seg.visit_live_span_rows(&live_chunk, |row_idx, sp| {
                        rank += 1;
                        let k = sp.lww_key();
                        let v = sp.lww_version();
                        let del = sp.is_lww_deleted();
                        // Suppress any span shadowed by a newer version or tombstone in another tenant group!
                        if let Some(&(gv, gdel, _, _)) = global_lww.get(&k)
                            && (gv > v || (gv == v && gdel && !del))
                        {
                            if !partial_winner_keys.contains(&k) {
                                superseded_refs.extend(
                                    crate::storage::merkle_dag::span_merkle_refs(&sp),
                                );
                            }
                            return;
                        }
                        let src = (src_seg_id, row_idx as u32);
                        if partial_winner_keys.contains(&k) {
                            if let Some(resolved_sp) = resolved_repack_partials.remove(&k) {
                                merged.insert(
                                    k,
                                    RepackMergedRow {
                                        merger: SpanLwwMerger::new(v, del, rank as u128, resolved_sp),
                                        source: src,
                                    },
                                );
                            }
                            return;
                        }
                        match merged.get_mut(&k) {
                            Some(cur) => {
                                if cur.merger.push_tracking_refs(
                                    v,
                                    del,
                                    rank as u128,
                                    sp,
                                    &mut superseded_refs,
                                ) {
                                    cur.source = src;
                                }
                            }
                            None => {
                                merged.insert(
                                    k,
                                    RepackMergedRow {
                                        merger: SpanLwwMerger::new(v, del, rank as u128, sp),
                                        source: src,
                                    },
                                );
                            }
                        }
                    })?;
                }
            }

            let mut entries: Vec<(Span, (u64, u32))> = merged
                .into_values()
                .filter_map(|row| {
                    let (_, del, _, sp) =
                        row.merger.finalize_with_superseded_refs(&mut superseded_refs);
                    if del {
                        if retain_tombstones {
                            Some((sp.compact_tombstone_copy(), row.source))
                        } else {
                            None
                        }
                    } else {
                        Some((sp, row.source))
                    }
                })
                .collect();
            if entries.is_empty() {
                continue;
            }

            // Sort by 4-level tenant hierarchy keeping every trace 100% contiguous.
            let mut trace_t: HashMap<TraceId, (String, String, String, String)> =
                HashMap::with_capacity(entries.len() / 4 + 1);
            for (s, _) in &entries {
                let tt = compact_span_tenant_tuple(s);
                trace_t
                    .entry(s.trace_id)
                    .and_modify(|cur| {
                        if cur.0.is_empty() && !tt.0.is_empty() {
                            cur.0 = tt.0.to_string();
                        }
                        if cur.1.is_empty() && !tt.1.is_empty() {
                            cur.1 = tt.1.to_string();
                        }
                        if cur.2.is_empty() && !tt.2.is_empty() {
                            cur.2 = tt.2.to_string();
                        }
                        if cur.3.is_empty() && !tt.3.is_empty() {
                            cur.3 = tt.3.to_string();
                        }
                    })
                    .or_insert_with(|| {
                        (
                            tt.0.to_string(),
                            tt.1.to_string(),
                            tt.2.to_string(),
                            tt.3.to_string(),
                        )
                    });
            }
            entries.sort_by(|(a, _), (b, _)| {
                let ta = trace_t.get(&a.trace_id);
                let tb = trace_t.get(&b.trace_id);
                ta.cmp(&tb)
                    .then_with(|| a.trace_id.cmp(&b.trace_id))
                    .then_with(|| a.start_ns.cmp(&b.start_ns))
                    .then_with(|| a.span_id.cmp(&b.span_id))
            });
            drop(trace_t);

            // Split cleanly at `trace_id` boundaries around `target_rows`.
            let max_hard = target_rows.saturating_mul(2);
            while !entries.is_empty() {
                let mut end = target_rows.min(entries.len());
                if end < entries.len() {
                    let boundary_tid = entries[end - 1].0.trace_id;
                    let mut ext = end;
                    while ext < entries.len()
                        && ext < max_hard
                        && entries[ext].0.trace_id == boundary_tid
                    {
                        ext += 1;
                    }
                    if ext == entries.len() || entries[ext].0.trace_id != boundary_tid {
                        end = ext;
                    } else {
                        let mut back = end;
                        while back > target_rows / 2
                            && entries[back - 1].0.trace_id == boundary_tid
                        {
                            back -= 1;
                        }
                        if back > target_rows / 2 {
                            end = back;
                        }
                    }
                }
                let mut chunk_spans = Vec::with_capacity(end);
                let mut chunk_sources = Vec::with_capacity(end);
                for (sp, src) in entries.drain(..end) {
                    chunk_spans.push(sp);
                    chunk_sources.push(src);
                }
                let (seg_id, allow_mmap) = reserve_slot()?;
                let (new_seg, order) = ColumnarSegment::write_with_options_handle_returning_order(
                    output_dir,
                    seg_id,
                    min_lsn,
                    max_lsn,
                    &chunk_spans,
                    key_ring.clone(),
                    merkle_handle,
                    allow_mmap,
                    compression_profile,
                )?;
                let aligned_sources: Vec<(u64, u32)> =
                    order.into_iter().map(|i| chunk_sources[i]).collect();
                rows_repacked = rows_repacked.saturating_add(chunk_spans.len());
                if *is_dedicated_pure && !is_mixed_tenant_segment(&new_seg) {
                    tenant_pure_segments_created += 1;
                }
                created_paths.push(new_seg.path.clone());
                new_segments.push(new_seg);
                row_sources.push(aligned_sources);
            }
        }
        Ok(())
    })();

    if let Err(e) = build_res {
        for seg in new_segments {
            drop(seg);
        }
        for p in created_paths {
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(crate::storage::fst_index::tidx_path_for_segment(&p));
        }
        return Err(e);
    }

    Ok(Some(PlannedTenantRepack {
        replaced_segments,
        new_segments,
        max_lsn,
        rows_repacked,
        tenant_pure_segments_created,
        superseded_refs,
        replaced_meta,
        row_sources,
    }))
}

/// Run one automatic tenant-partitioned compaction + `0xB4 SCOL` score upgrade pass directly
/// against open [`ColumnarStore`] and optional [`EvalLsmStore`] instances.
pub fn run_auto_compaction_pass_on_stores(
    columnar: &mut ColumnarStore,
    eval_lsm: Option<&mut EvalLsmStore>,
    config: &AutoTenantCompactorConfig,
) -> Result<AutoCompactionPassResult> {
    let t0 = Instant::now();
    if !config.enabled {
        return Ok(AutoCompactionPassResult::default());
    }

    let snapshot = columnar.snapshot_segments();
    // Detached pending cold segments may hold older versions of keys tombstoned locally;
    // inflate `total_segs` so `build_tenant_repack_offlock` keeps `retain_tombstones == true`.
    let total_segs = snapshot.len() + usize::from(columnar.has_pending_cold());
    let selected = select_mixed_segments_for_cycle(&snapshot, config);
    let mixed_detected = selected.len();

    let mut segments_repacked = 0usize;
    let mut output_segments_created = 0usize;
    let mut tenant_pure_segments_created = 0usize;
    let mut rows_repacked = 0usize;

    if !selected.is_empty() {
        let dir = columnar.dir().to_path_buf();
        let kr = columnar.key_ring_clone();
        let compression_profile = columnar.compression_profile();
        if let Some(plan) = build_tenant_repack_offlock_with_profile(
            &selected,
            total_segs,
            &dir,
            config,
            kr,
            None,
            compression_profile,
            || Ok(columnar.reserve_offlock_flush_slot()),
        )? {
            let in_cnt = plan.replaced_segments.len();
            let out_cnt = plan.new_segments.len();
            let pure_cnt = plan.tenant_pure_segments_created;
            let repacked = plan.rows_repacked;
            if plan.commit_to_columnar_store(columnar)? {
                segments_repacked = in_cnt;
                output_segments_created = out_cnt;
                tenant_pure_segments_created = pure_cnt;
                rows_repacked = repacked;
            }
        }
    }

    let mut score_ssts_upgraded = 0usize;
    if config.auto_upgrade_scores_scol
        && let Some(lsm) = eval_lsm
    {
        score_ssts_upgraded = lsm.compact_all()?;
    }

    let did_work = segments_repacked > 0 || score_ssts_upgraded > 0;
    Ok(AutoCompactionPassResult {
        mixed_segments_detected: mixed_detected,
        segments_repacked,
        output_segments_created,
        tenant_pure_segments_created,
        rows_repacked,
        score_ssts_upgraded,
        did_work,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Self-contained online compaction pass over a TrajectDB data directory (supporting both standard
/// `<data_dir>/segments` + `<data_dir>/eval_lsm` layout and a direct segments directory).
pub fn run_auto_compaction_pass(
    data_dir: &Path,
    config: &AutoTenantCompactorConfig,
    key_ring: Option<KeyRing>,
) -> Result<AutoCompactionPassResult> {
    let t0 = Instant::now();
    if !config.enabled {
        return Ok(AutoCompactionPassResult::default());
    }

    let segs_dir = if data_dir.join("segments").is_dir() {
        Some(data_dir.join("segments"))
    } else if data_dir.join("MANIFEST").is_file() {
        Some(data_dir.to_path_buf())
    } else {
        None
    };

    let eval_dir = if data_dir.join("eval_lsm").is_dir() {
        Some(data_dir.join("eval_lsm"))
    } else if data_dir.join("LSM_MANIFEST").is_file() {
        Some(data_dir.to_path_buf())
    } else {
        None
    };

    let mut eval_lsm = if config.auto_upgrade_scores_scol {
        match eval_dir {
            Some(ref d) => Some(EvalLsmStore::open_with_keyring(
                d,
                4 * 1024 * 1024,
                key_ring.clone(),
            )?),
            None => None,
        }
    } else {
        None
    };

    if let Some(ref sd) = segs_dir {
        let mut columnar = ColumnarStore::open_with_keyring(sd, key_ring)?;
        return run_auto_compaction_pass_on_stores(&mut columnar, eval_lsm.as_mut(), config);
    }

    let mut score_ssts_upgraded = 0usize;
    if let Some(ref mut lsm) = eval_lsm {
        score_ssts_upgraded = lsm.compact_all()?;
    }
    Ok(AutoCompactionPassResult {
        mixed_segments_detected: 0,
        segments_repacked: 0,
        output_segments_created: 0,
        tenant_pure_segments_created: 0,
        rows_repacked: 0,
        score_ssts_upgraded,
        did_work: score_ssts_upgraded > 0,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

struct AutoCompactorSignal {
    stop: bool,
    trigger_seq: u64,
    completed_seq: u64,
}

/// Handle to a running named background thread (`trajectdb-auto-tenant-compactor`) that periodically
/// (or on demand via [`AutoTenantCompactorHandle::trigger_now`]) converges mixed-tenant segments into
/// tenant-pure segments and upgrades legacy/L0 score `.tsst` files to `0xB4 SCOL`, stopping cleanly
/// and promptly on [`AutoTenantCompactorHandle::shutdown`] / `Drop`.
pub struct AutoTenantCompactorHandle {
    state: Arc<(Mutex<AutoCompactorSignal>, Condvar)>,
    stats: Arc<AutoTenantCompactorStats>,
    thread: Option<JoinHandle<()>>,
}

impl AutoTenantCompactorHandle {
    /// Spawn the named background auto-compactor thread driven by a caller-provided pass closure
    /// (enabling `engine.rs` to perform off-lock repacking + brief atomic manifest swaps!).
    pub fn spawn_with_callback<F>(
        config: AutoTenantCompactorConfig,
        pass_fn: F,
    ) -> Result<Self>
    where
        F: Fn() -> Result<AutoCompactionPassResult> + Send + 'static,
    {
        let stats = Arc::new(AutoTenantCompactorStats::default());
        let state = Arc::new((
            Mutex::new(AutoCompactorSignal {
                stop: !config.enabled,
                trigger_seq: 0,
                completed_seq: 0,
            }),
            Condvar::new(),
        ));

        if !config.enabled {
            return Ok(Self {
                state,
                stats,
                thread: None,
            });
        }

        let state_bg = Arc::clone(&state);
        let stats_bg = Arc::clone(&stats);
        let check_interval = config.check_interval.max(Duration::from_millis(1));
        let handle = thread::Builder::new()
            .name("trajectdb-auto-tenant-compactor".to_string())
            .spawn(move || {
                let (lock, cvar) = &*state_bg;
                loop {
                    let target_seq = {
                        let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                        let (guard, _) = cvar
                            .wait_timeout_while(guard, check_interval, |s| {
                                !s.stop && s.trigger_seq == s.completed_seq
                            })
                            .unwrap_or_else(|p| p.into_inner());
                        if guard.stop {
                            break;
                        }
                        guard.trigger_seq
                    };

                    let t0 = Instant::now();
                    match pass_fn() {
                        Ok(res) => {
                            stats_bg.cycles_run.fetch_add(1, Ordering::Relaxed);
                            stats_bg
                                .last_cycle_ms
                                .store(res.duration_ms, Ordering::Relaxed);
                            if res.segments_repacked > 0 {
                                stats_bg
                                    .tenant_compactions_completed
                                    .fetch_add(1, Ordering::Relaxed);
                                stats_bg
                                    .segments_repacked
                                    .fetch_add(res.segments_repacked as u64, Ordering::Relaxed);
                            }
                            if res.score_ssts_upgraded > 0 {
                                stats_bg
                                    .score_ssts_upgraded
                                    .fetch_add(res.score_ssts_upgraded as u64, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            stats_bg.cycles_run.fetch_add(1, Ordering::Relaxed);
                            stats_bg
                                .last_cycle_ms
                                .store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                            stats_bg.errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    {
                        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                        guard.completed_seq = guard.completed_seq.max(target_seq);
                        cvar.notify_all();
                    }
                }
            })
            .map_err(DbError::Io)?;

        Ok(Self {
            state,
            stats,
            thread: Some(handle),
        })
    }

    /// Spawn the named background auto-compactor thread directly against a TrajectDB data directory.
    pub fn spawn_for_dir(
        data_dir: PathBuf,
        config: AutoTenantCompactorConfig,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let cfg_bg = config.clone();
        Self::spawn_with_callback(config, move || {
            run_auto_compaction_pass(&data_dir, &cfg_bg, key_ring.clone())
        })
    }

    /// Immediately wake the background thread to execute a compaction pass via `Condvar`.
    pub fn trigger_now(&self) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        if !guard.stop {
            guard.trigger_seq = guard.trigger_seq.wrapping_add(1);
            cvar.notify_all();
        }
    }

    /// Wake the background thread immediately and wait up to `timeout` for that pass to finish.
    /// Returns `true` when the triggered pass completed before `timeout` (and thread wasn't stopped).
    pub fn trigger_now_and_wait(&self, timeout: Duration) -> bool {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        if guard.stop {
            return false;
        }
        guard.trigger_seq = guard.trigger_seq.wrapping_add(1);
        let target = guard.trigger_seq;
        cvar.notify_all();
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |s| !s.stop && s.completed_seq < target)
            .unwrap_or_else(|p| p.into_inner());
        guard.completed_seq >= target
    }

    pub fn stats(&self) -> &Arc<AutoTenantCompactorStats> {
        &self.stats
    }

    pub fn stats_snapshot(&self) -> AutoTenantCompactorStatsSnapshot {
        self.stats.snapshot()
    }

    /// Promptly stop and join the background compactor thread (idempotent).
    pub fn shutdown(&mut self) {
        let (lock, cvar) = &*self.state;
        {
            let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            guard.stop = true;
            cvar.notify_all();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AutoTenantCompactorHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::TraceId;
    use crate::model::span::{Span, SpanKind, SpanStatus};
    use crate::storage::object_store::LocalFsObjectStore;

    fn make_test_span(
        trace_id: TraceId,
        span_id: SpanId,
        start_ns: u64,
        project_id: Option<&str>,
    ) -> Span {
        let mut attrs = BTreeMap::new();
        if let Some(p) = project_id {
            attrs.insert("project_id".into(), JsonValue::String(p.into()));
        }
        Span {
            trace_id,
            span_id,
            name: "op".into(),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 1_000,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Default::default()
        }
    }

    fn publish_segment(
        store: &Arc<dyn ObjectStore>,
        catalog: &ManifestCatalog,
        tmp_dir: &Path,
        seg_id: u64,
        spans: &[Span],
    ) {
        let built = ColumnarSegment::write_with_keyring(tmp_dir, seg_id, seg_id, seg_id, spans, None)
            .unwrap();
        let raw = fs::read(&built.path).unwrap();
        let _ = fs::remove_file(&built.path);
        let key = catalog.segment_key(seg_id);
        store.put(&key, &raw).unwrap();
        let entry = ManifestSegmentEntry {
            segment_id: seg_id,
            filename: format!("seg_{seg_id:08}.tseg"),
            object_key: key,
            file_size_bytes: raw.len() as u64,
            row_count: built.zonemap.row_count as u64,
            min_start_ns: built.zonemap.min_start_ns,
            max_start_ns: built.zonemap.max_start_ns,
            min_lsn: built.zonemap.min_lsn,
            max_lsn: built.zonemap.max_lsn,
        };
        catalog
            .append_segments_cas("test-writer", &[entry], seg_id, 4)
            .unwrap();
    }

    #[test]
    fn test_compactor_bounded_dedup_window_and_mixed_trace_project_order() {
        let nonce = SpanId::new_random().to_hex();
        let base_dir = std::env::temp_dir().join(format!("trajectdb_compactor_unit_{nonce}"));
        let obj_dir = base_dir.join("obj");
        let seg_dir = base_dir.join("segs");
        let scratch_dir = base_dir.join("scratch");
        fs::create_dir_all(&seg_dir).unwrap();

        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        let prefix = "trajectdb/compactor_unit";
        let catalog = ManifestCatalog::new(store.clone(), prefix);
        let base_ns = 1_730_000_000_000_000_000u64;

        // Build 60 unique traces (each with 2 spans: one UNTAGGED earlier span + one TAGGED `proj_z`
        // later span so `ColumnarSegment::write` sorts BOTH under `trace_proj = "proj_z"`!).
        let mut all_spans = Vec::new();
        for i in 0..60u64 {
            let tid = TraceId::new_random();
            let s1 = make_test_span(tid, SpanId::new_random(), base_ns + i * 100, None);
            let s2 = make_test_span(tid, SpanId::new_random(), base_ns + i * 100 + 50, Some("proj_z"));
            all_spans.push(s1);
            all_spans.push(s2);
        }

        // Segment 1: all 120 spans; Segment 2: duplicate copy of all 120 spans!
        publish_segment(&store, &catalog, &seg_dir, 1, &all_spans);
        publish_segment(&store, &catalog, &seg_dir, 2, &all_spans);

        let mut compactor =
            StatelessCompactor::new("worker-bounded", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        // Tiny dedup window cap (far smaller than 120 rows!) proves sorted consecutive dedup +
        // aligned per-trace `trace_proj` sort keys eliminate ALL 120 duplicates with O(1) RAM!
        compactor.dedup_window_cap = 8;

        let report = compactor.compact_once(4, 100_000).unwrap();
        assert!(report.committed);
        assert_eq!(report.input_segments, 2);
        assert_eq!(
            report.compacted_rows, 120,
            "all 120 duplicate spans (including untagged spans inside tagged traces) must be deduplicated even with tiny bounded dedup window"
        );

        let _ = fs::remove_dir_all(&base_dir);
    }

    fn strip_scol_0xb4_from_tsst_file(path: &Path) {
        let mut raw = fs::read(path).unwrap();
        assert!(raw.len() > 16);
        assert_eq!(&raw[0..4], b"TSST");
        let meta_len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        let meta_start = 8usize;
        let meta_end = meta_start + meta_len;
        let body_and_len = raw[meta_end..raw.len() - 4].to_vec();

        // Parse meta_buf up to 0xB4 (entry_count varint + min/max_key + bloom + 0xB2 blocks + optional 0xB3).
        let m = &raw[meta_start..meta_end];
        let mut pos = 0usize;
        let _entry_count = crate::codec::varint::decode_u64(m, &mut pos).unwrap();
        for _ in 0..2 {
            let l = crate::codec::varint::decode_u64(m, &mut pos).unwrap() as usize;
            pos += l;
        }
        let blen = crate::codec::varint::decode_u64(m, &mut pos).unwrap() as usize;
        pos += blen;
        if pos < m.len() && m[pos] == 0xB2 {
            pos += 1;
            let bcnt = crate::codec::varint::decode_u64(m, &mut pos).unwrap() as usize;
            for _ in 0..bcnt {
                let l1 = crate::codec::varint::decode_u64(m, &mut pos).unwrap() as usize;
                pos += l1;
                let l2 = crate::codec::varint::decode_u64(m, &mut pos).unwrap() as usize;
                pos += l2;
                pos += 12;
            }
        }
        // Optional 0xB3 score rollup
        if pos < m.len() && m[pos] == 0xB3 {
            pos += 1;
            let rlen = crate::codec::varint::decode_u64(m, &mut pos).unwrap() as usize;
            pos += rlen;
        }
        assert!(
            pos < m.len() && m[pos] == 0xB4,
            "expected 0xB4 SCOL trailer in freshly compacted .tsst"
        );
        let trimmed_meta = &m[..pos];
        let mut rebuilt = Vec::with_capacity(8 + trimmed_meta.len() + body_and_len.len() + 4);
        rebuilt.extend_from_slice(b"TSST");
        rebuilt.extend_from_slice(&(trimmed_meta.len() as u32).to_le_bytes());
        rebuilt.extend_from_slice(trimmed_meta);
        rebuilt.extend_from_slice(&body_and_len);
        let crc = crate::crypto::crc32c::crc32c(&rebuilt);
        rebuilt.extend_from_slice(&crc.to_le_bytes());
        raw.clear();
        raw.extend_from_slice(&rebuilt);
        fs::write(path, &raw).unwrap();
    }

    #[test]
    fn test_auto_tenant_compactor_converges_mixed_segments_and_legacy_scol_and_handle_lifecycle() {
        use crate::model::eval::{EvalScore, ScoreSource};

        let nonce = SpanId::new_random().to_hex();
        let data_dir = std::env::temp_dir().join(format!("trajectdb_auto_compact_{nonce}"));
        let segs_dir = data_dir.join("segments");
        let lsm_dir = data_dir.join("eval_lsm");
        fs::create_dir_all(&segs_dir).unwrap();
        fs::create_dir_all(&lsm_dir).unwrap();

        let tenants = ["proj_alpha", "proj_beta", "proj_gamma"];
        let base_ns = 1_740_000_000_000_000_000u64;
        let mut expected_spans: HashMap<(TraceId, SpanId), String> = HashMap::new();

        // 1. Write 3 mixed-tenant `.tseg` segments (each containing all 3 tenants: 30 spans/tenant/seg).
        {
            let mut cstore = ColumnarStore::open(&segs_dir).unwrap();
            let mut lsn = 1u64;
            for seg_round in 0..3u64 {
                let mut batch = Vec::new();
                let start_lsn = lsn;
                for (ti, &tenant) in tenants.iter().enumerate() {
                    for row in 0..30u64 {
                        let tid = TraceId::new_random();
                        let sid = SpanId::new_random();
                        let mut sp = make_test_span(
                            tid,
                            sid,
                            base_ns + seg_round * 1_000_000 + (ti as u64) * 10_000 + row * 10,
                            Some(tenant),
                        );
                        sp.attributes
                            .insert("org_id".into(), JsonValue::String("shared_org".into()));
                        expected_spans.insert((tid, sid), tenant.to_string());
                        batch.push(sp);
                        lsn += 1;
                    }
                }
                cstore.flush_spans(&batch, start_lsn, lsn - 1).unwrap();
            }
            assert_eq!(cstore.segments.len(), 3);
            for seg in &cstore.segments {
                assert!(
                    is_mixed_tenant_segment(seg),
                    "input segment {} must be detected as mixed-tenant",
                    seg.zonemap.segment_id
                );
            }
        }

        // 2. Write 45 eval scores into EvalLsmStore, compact to L1, and strip 0xB4 SCOL trailer
        //    to simulate a legacy pre-SCOL `.tsst` file on disk!
        let mut expected_score_ids: HashSet<String> = HashSet::new();
        {
            let mut lsm = EvalLsmStore::open(&lsm_dir, 4 * 1024 * 1024).unwrap();
            for i in 0..45u64 {
                let tid = TraceId::new_random();
                let score = EvalScore {
                    score_id: format!("sc_{i:04}"),
                    trace_id: tid,
                    span_id: None,
                    name: if i % 2 == 0 {
                        "accuracy".into()
                    } else {
                        "latency_grade".into()
                    },
                    value_num: Some((i as f64) / 45.0),
                    value_bool: Some(i % 2 == 0),
                    value_cat: None,
                    source: ScoreSource::LlmJudge,
                    evaluator_version: "v1".into(),
                    rationale: format!("rationale payload {i}"),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    created_ns: base_ns + i * 1_000,
                    version_ns: base_ns + i * 1_000,
                };
                expected_score_ids.insert(score.score_id.clone());
                lsm.put_score(&score).unwrap();
            }
            lsm.compact_all().unwrap();
            assert!(lsm.has_scol_index());
        }
        // Strip 0xB4 trailer from every `.tsst` file in `lsm_dir`.
        for entry in fs::read_dir(&lsm_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("tsst") {
                strip_scol_0xb4_from_tsst_file(&p);
            }
        }
        {
            let legacy_lsm = EvalLsmStore::open(&lsm_dir, 4 * 1024 * 1024).unwrap();
            assert!(
                !legacy_lsm.has_scol_index(),
                "legacy stripped .tsst must report has_scol_index() == false before auto-compactor runs"
            );
            assert_eq!(legacy_lsm.all_scores().unwrap().len(), 45);
        }

        // 3. Run one direct `run_auto_compaction_pass`: must converge mixed segments -> 3 tenant-pure
        //    segments AND upgrade legacy score `.tsst` -> `0xB4 SCOL` with 100% row preservation!
        let cfg = AutoTenantCompactorConfig::default()
            .with_min_mixed_segments(2)
            .with_tenant_split_threshold_rows(50)
            .with_auto_upgrade_scores_scol(true)
            .with_max_segments_per_cycle(16);
        let res = run_auto_compaction_pass(&data_dir, &cfg, None).unwrap();
        assert!(res.did_work);
        assert_eq!(res.mixed_segments_detected, 3);
        assert_eq!(res.segments_repacked, 3);
        assert_eq!(res.output_segments_created, 3);
        assert_eq!(res.tenant_pure_segments_created, 3);
        assert_eq!(res.rows_repacked, 270);
        assert!(res.score_ssts_upgraded >= 1);

        // Verify 100% span preservation AND tenant purity (including shared org_id non-loop safety!).
        {
            let reopened = ColumnarStore::open(&segs_dir).unwrap();
            assert_eq!(reopened.segments.len(), 3);
            let mut observed: HashMap<(TraceId, SpanId), String> = HashMap::new();
            for seg in &reopened.segments {
                assert!(
                    !is_mixed_tenant_segment(seg),
                    "output segment {} must be tenant-pure (even with shared org_id!)",
                    seg.zonemap.segment_id
                );
                let spans = seg.read_all_spans().unwrap();
                assert_eq!(spans.len(), 90);
                let first_proj = spans[0]
                    .attributes
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .unwrap()
                    .to_string();
                for sp in spans {
                    let p = sp
                        .attributes
                        .get("project_id")
                        .and_then(|v| v.as_str())
                        .unwrap()
                        .to_string();
                    assert_eq!(p, first_proj, "all rows in output segment must belong to one tenant");
                    observed.insert((sp.trace_id, sp.span_id), p);
                }
            }
            assert_eq!(observed, expected_spans);
        }

        // Verify 100% score preservation AND `0xB4 SCOL` upgrade!
        {
            let upgraded_lsm = EvalLsmStore::open(&lsm_dir, 4 * 1024 * 1024).unwrap();
            assert!(
                upgraded_lsm.has_scol_index(),
                "auto-compactor must upgrade legacy score SST to 0xB4 SCOL"
            );
            let got_ids: HashSet<String> = upgraded_lsm
                .all_scores()
                .unwrap()
                .into_iter()
                .map(|s| s.score_id)
                .collect();
            assert_eq!(got_ids, expected_score_ids);
        }

        // Second pass immediately after convergence MUST be a zero-work no-op!
        let res2 = run_auto_compaction_pass(&data_dir, &cfg, None).unwrap();
        assert!(!res2.did_work);
        assert_eq!(res2.segments_repacked, 0);
        assert_eq!(res2.score_ssts_upgraded, 0);

        // 4. Test background `AutoTenantCompactorHandle` (`trigger_now_and_wait` + prompt `Drop`)!
        let bg_dir = std::env::temp_dir().join(format!("trajectdb_auto_bg_{nonce}"));
        let bg_segs = bg_dir.join("segments");
        let bg_lsm = bg_dir.join("eval_lsm");
        fs::create_dir_all(&bg_segs).unwrap();
        fs::create_dir_all(&bg_lsm).unwrap();
        {
            let mut cstore = ColumnarStore::open(&bg_segs).unwrap();
            for r in 0..2u64 {
                let mut batch = Vec::new();
                for t in ["tenant_x", "tenant_y"] {
                    for i in 0..35u64 {
                        batch.push(make_test_span(
                            TraceId::new_random(),
                            SpanId::new_random(),
                            base_ns + r * 100_000 + i,
                            Some(t),
                        ));
                    }
                }
                cstore.flush_spans(&batch, r * 100 + 1, r * 100 + 70).unwrap();
            }
            let mut lsm = EvalLsmStore::open(&bg_lsm, 4 * 1024 * 1024).unwrap();
            for r in 0..2u64 {
                for i in 0..10u64 {
                    lsm.put_score(&EvalScore {
                        score_id: format!("bg_{r}_{i}"),
                        trace_id: TraceId::new_random(),
                        span_id: None,
                        name: "helpfulness".into(),
                        value_num: Some(0.95),
                        value_bool: Some(true),
                        value_cat: None,
                        source: ScoreSource::Heuristic,
                        evaluator_version: "v1".into(),
                        rationale: String::new(),
                        experiment_id: String::new(),
                        dataset_item_id: String::new(),
                        created_ns: base_ns + r * 1000 + i,
                        version_ns: base_ns + r * 1000 + i,
                    })
                    .unwrap();
                }
                lsm.flush().unwrap();
            }
        }

        let bg_cfg = AutoTenantCompactorConfig::default()
            .with_check_interval(Duration::from_secs(30))
            .with_min_mixed_segments(2)
            .with_tenant_split_threshold_rows(50)
            .with_auto_upgrade_scores_scol(true);
        let handle = AutoTenantCompactorHandle::spawn_for_dir(bg_dir.clone(), bg_cfg, None).unwrap();
        assert!(
            handle.trigger_now_and_wait(Duration::from_secs(10)),
            "background auto-compactor must wake immediately via Condvar"
        );
        let snap = handle.stats_snapshot();
        assert!(snap.cycles_run >= 1);
        assert_eq!(snap.tenant_compactions_completed, 1);
        assert_eq!(snap.segments_repacked, 2);
        assert!(snap.score_ssts_upgraded >= 2);
        assert_eq!(snap.errors, 0);

        // Prompt shutdown via `Drop` MUST NOT wait for the 30s check interval!
        let drop_t0 = Instant::now();
        drop(handle);
        assert!(
            drop_t0.elapsed() < Duration::from_secs(1),
            "AutoTenantCompactorHandle Drop must shut down promptly without sleeping check_interval"
        );

        let bg_reopened = ColumnarStore::open(&bg_segs).unwrap();
        assert_eq!(bg_reopened.segments.len(), 2);
        assert_eq!(bg_reopened.total_rows(), 140);
        for seg in &bg_reopened.segments {
            assert!(!is_mixed_tenant_segment(seg));
        }
        let bg_lsm_reopened = EvalLsmStore::open(&bg_lsm, 4 * 1024 * 1024).unwrap();
        assert!(bg_lsm_reopened.has_scol_index());
        assert_eq!(bg_lsm_reopened.all_scores().unwrap().len(), 20);

        let _ = fs::remove_dir_all(&data_dir);
        let _ = fs::remove_dir_all(&bg_dir);
    }

    #[test]
    fn test_auto_tenant_compactor_concurrent_reader_safety_and_tdv_optimistic_abort() {
        let nonce = SpanId::new_random().to_hex();
        let segs_dir = std::env::temp_dir().join(format!("trajectdb_auto_reader_{nonce}"));
        fs::create_dir_all(&segs_dir).unwrap();
        let base_ns = 1_745_000_000_000_000_000u64;

        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        for r in 0..2u64 {
            let mut batch = Vec::new();
            for t in ["t1", "t2"] {
                for i in 0..20u64 {
                    batch.push(make_test_span(
                        TraceId::new_random(),
                        SpanId::new_random(),
                        base_ns + r * 10_000 + i,
                        Some(t),
                    ));
                }
            }
            store.flush_spans(&batch, r * 50 + 1, r * 50 + 40).unwrap();
        }

        // 1. Optimistic validation aborts cleanly if a concurrent `.tdv` soft-delete lands while
        //    off-lock repacking is in flight (NEVER resurrects deleted rows!).
        let cfg = AutoTenantCompactorConfig::default()
            .with_min_mixed_segments(2)
            .with_tenant_split_threshold_rows(25);
        {
            let snap1 = store.snapshot_segments();
            let selected1 = select_mixed_segments_for_cycle(&snap1, &cfg);
            assert_eq!(selected1.len(), 2);
            let seg0_id = selected1[0].zonemap.segment_id;
            let plan = build_tenant_repack_offlock(
                &selected1,
                snap1.len(),
                &segs_dir,
                &cfg,
                None,
                None,
                || Ok(store.reserve_offlock_flush_slot()),
            )
            .unwrap()
            .expect("expected repack plan");
            let built_paths: Vec<PathBuf> =
                plan.new_segments.iter().map(|s| s.path.clone()).collect();
            // Concurrent soft-delete mutates seg0 before `commit_to_columnar_store`!
            store.soft_delete_rows_in_segment(seg0_id, &[0, 1]).unwrap();
            let committed = plan.commit_to_columnar_store(&mut store).unwrap();
            assert!(!committed, "commit must abort cleanly on concurrent .tdv mutation");
            for bp in &built_paths {
                assert!(!bp.exists(), "aborted repack output must be cleaned up from disk");
            }
        }

        // 2. Concurrent reader holding `Arc<ColumnarSegment>` across compaction still reads cleanly,
        //    and retired file unlinks only after the last reader Arc drops!
        let reader_arc = Arc::clone(&store.segments[0]);
        let retired_path = reader_arc.path.clone();
        let pass_res = run_auto_compaction_pass_on_stores(&mut store, None, &cfg).unwrap();
        assert!(pass_res.did_work);
        assert_eq!(pass_res.segments_repacked, 2);
        assert_eq!(store.total_rows(), 78); // 80 - 2 soft-deleted rows!
        // Retired file is STILL readable while reader holds `reader_arc`!
        assert!(retired_path.exists());
        assert_eq!(reader_arc.read_all_spans().unwrap().len(), 38);
        drop(reader_arc);
        assert!(
            !retired_path.exists(),
            "retired .tseg must unlink automatically once last reader Arc drops"
        );

        let _ = fs::remove_dir_all(&segs_dir);
    }

    #[test]
    fn auto_tenant_repack_carries_forward_concurrent_lww_tdv_deltas() {
        let segs_dir = std::env::temp_dir().join(format!(
            "auto-repack-lww-delta-{}",
            TraceId::new_random().to_hex()
        ));
        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        for round in 0u64..2 {
            let mut batch = Vec::new();
            for i in 0u64..20 {
                let proj = if i.is_multiple_of(2) {
                    "proj-alpha"
                } else {
                    "proj-beta"
                };
                let start_ns = 1_000 + round * 100 + i;
                let mut sp = Span {
                    trace_id: TraceId(((round * 100 + i + 1) as u128).to_be_bytes()),
                    span_id: SpanId((round * 100 + i + 1).to_be_bytes()),
                    start_ns,
                    end_ns: start_ns + 10,
                    name: format!("r{round}-s{i}"),
                    ..Span::default()
                };
                sp.attributes
                    .insert("project_id".into(), JsonValue::String(proj.into()));
                sp.attributes.insert("_version".into(), JsonValue::Int(1));
                batch.push(sp);
            }
            store
                .flush_spans(&batch, round * 50 + 1, round * 50 + 20)
                .unwrap();
        }

        let cfg = AutoTenantCompactorConfig::default()
            .with_min_mixed_segments(2)
            .with_tenant_split_threshold_rows(15);
        let snap = store.snapshot_segments();
        let selected = select_mixed_segments_for_cycle(&snap, &cfg);
        assert_eq!(selected.len(), 2);
        let seg0_id = selected[0].zonemap.segment_id;
        let seg1_id = selected[1].zonemap.segment_id;
        let deleted_sids: HashSet<SpanId> = [
            selected[0].read_span_at(0).unwrap().unwrap().span_id,
            selected[0].read_span_at(5).unwrap().unwrap().span_id,
            selected[1].read_span_at(3).unwrap().unwrap().span_id,
        ]
        .into_iter()
        .collect();

        let plan = build_tenant_repack_offlock(
            &selected,
            snap.len(),
            &segs_dir,
            &cfg,
            None,
            None,
            || Ok(store.reserve_offlock_flush_slot()),
        )
        .unwrap()
        .expect("expected repack plan");

        // Concurrent LWW supersession `.tdv` updates mutate both input segments before commit.
        store
            .soft_delete_lww_superseded_rows_in_segment(seg0_id, &[0, 5])
            .unwrap();
        store
            .soft_delete_lww_superseded_rows_in_segment(seg1_id, &[3])
            .unwrap();
        drop(selected);
        drop(snap);

        let committed = plan.commit_to_columnar_store(&mut store).unwrap();
        assert!(
            committed,
            "auto-tenant repack must commit by carrying forward concurrent LWW .tdv deltas"
        );
        assert_eq!(store.total_rows(), 37);

        let verify_store = |cs: &ColumnarStore| {
            let mut live_ids = HashSet::new();
            for seg in &cs.segments {
                for sp in seg.read_all_spans().unwrap() {
                    assert!(
                        !deleted_sids.contains(&sp.span_id),
                        "superseded span {:?} resurrected after repack",
                        sp.span_id
                    );
                    live_ids.insert(sp.span_id);
                }
            }
            assert_eq!(live_ids.len(), 37);
        };
        verify_store(&store);
        drop(store);

        let reopened = ColumnarStore::open(&segs_dir).unwrap();
        verify_store(&reopened);
        drop(reopened);
        let _ = fs::remove_dir_all(&segs_dir);
    }
}
