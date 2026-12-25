//! High-Throughput Multi-Shard Bulk Converter (`ClickHouse JSONEachRow .jsonl/.jsonl.zst` ->
//! Native TrajectDB Shards + GCS/S3 ObjectStore Publish + Zero-Gap `cutoff_manifest.json`).
//!
//! Architecture:
//! - Streams uncompressed `.jsonl` AND Zstd-compressed `.jsonl.zst` exports directly in-process
//!   via `zstd::stream::read::Decoder` (zero shell subprocesses, bounded RAM even on 200+ GiB dumps).
//! - **Compound Shard Routing (`BLAKE3(project_id || 0x00 || trace_id) % num_shards`)**:
//!   - Even a mega-elephant single customer holding 50%+ of all spans distributes evenly across
//!     ALL `N` shards (~1/N each).
//!   - Every span (and trace-scoped companion row) belonging to `(project_id, trace_id)` stays
//!     co-located on ONE shard for O(1) single-shard trace hydration and agent-graph queries.
//! - **Strict Cutoff Fence (`--cutoff-ts <ISO8601|unix_ns>`)**:
//!   - Strictly excludes records with timestamp `> cutoff_ts_ns` and emits `cutoff_manifest.json`
//!     with exact kept/dropped counts, raw/compressed bytes, min/max timestamps, and per-shard
//!     CDC catch-up watermarks.
//! - **Parallel Pipeline**:
//!   - Parallel JSON parser workers feed `N` dedicated per-shard `TrajectDb` writers over bounded
//!     channels, producing TrajectDB's optimal native layout:
//!     4 MiB solid-block Zstd(3) Merkle packfiles + `.tseg` (with `trace_id_hll`, Fast-LZ4/FSST,
//!     shredded subcolumns) + `.tidx` FST + `.ctseg` V2 Zstd companion tables!
//!   - Optionally publishes all shards in parallel to `gs://bucket/prefix/shard_<i>/` (or any
//!     [`ObjectStore`]) using parallel segment/pack uploads + atomic CAS manifests!

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Instant;

use crate::cluster::sharding::{
    canonical_shard_key, ConsistentHashRing, DEFAULT_VNODES_PER_SHARD,
};
use crate::codec::compress::CompressionProfile;
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::engine::{DbConfig, TrajectDb};
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::now_unix_nanos;
use crate::model::span::{parse_timestamp_str_to_ns, parse_timestamp_to_ns, Span};
use crate::storage::columnar_seg::ColumnarStore;
use crate::storage::compactor::ManifestEvalSstEntry;
use crate::storage::custom_tables::{
    is_reserved_table_name, CustomColDef, CustomColType, CustomRow, CustomTableEngine,
    CustomTableSchema,
};
use crate::storage::merkle_dag::MerkleDagStore;
use crate::storage::object_store::ObjectStore;
use crate::storage::wal::SyncMode;

/// Canonical ClickHouse companion table file input (`table` + `.jsonl` or `.jsonl.zst` path).
#[derive(Debug, Clone)]
pub struct CompanionTableInput {
    /// Logical source table name (e.g. `traces`, `trace_sessions`, `end_users`,
    /// `tracer_eval_logger`, `model_hub_cell`, `usage_apicalllog`, `trajectory_items`).
    pub table: String,
    pub path: PathBuf,
}

/// Configuration for [`bulk_convert`].
#[derive(Clone)]
pub struct BulkConvertConfig {
    /// One or more ClickHouse JSONEachRow `.jsonl` / `.jsonl.zst` span export files.
    pub span_files: Vec<PathBuf>,
    /// Optional companion ClickHouse JSONEachRow `.jsonl` / `.jsonl.zst` export files.
    pub companion_files: Vec<CompanionTableInput>,
    /// Number of output shards (`shard_0 .. shard_{num_shards-1}`). Must be `>= 1`.
    pub num_shards: usize,
    /// Optional local output directory (`<out_dir>/shard_0 .. shard_{N-1}` + `cutoff_manifest.json`).
    /// When `None`, shards are built in a temporary scratch directory and removed after publishing
    /// to `object_store`.
    pub out_dir: Option<PathBuf>,
    /// Optional remote `ObjectStore` + base prefix (e.g. `gs://bucket/prefix` -> publishes
    /// `{prefix}/shard_0 .. {prefix}/shard_{N-1}` + `{prefix}/cutoff_manifest.json`).
    pub object_store: Option<(Arc<dyn ObjectStore>, String)>,
    /// Optional scratch directory used only when `out_dir` is `None`.
    pub scratch_dir: Option<PathBuf>,
    /// Optional strict cutoff timestamp (`ISO-8601` or `unix_ns` string).
    /// Records with timestamp strictly greater than `cutoff_ts` are excluded!
    pub cutoff_ts: Option<String>,
    /// Number of parallel JSON parse/route workers (defaults to CPU count clamped `2..=16`).
    pub workers: usize,
    /// Lines buffered per parallel parse batch (default `4_096`).
    pub parse_batch_lines: usize,
    /// Raw byte ceiling per parallel parse batch (default `16 MiB`).
    pub parse_batch_bytes: usize,
    /// Per-shard `.tseg` flush threshold in rows (default `32_768`).
    pub segment_rows: usize,
    /// Per-shard `.tseg` flush threshold in raw bytes (default `128 MiB`).
    pub segment_bytes: usize,
    /// Compression profile (`Balanced` = 4 MiB solid-block Zstd(3) Merkle + Fast-LZ4/FSST `.tseg` + `.ctseg` V2 Zstd).
    pub compression_profile: CompressionProfile,
    /// Optional AEAD encryption `KeyRing` for at-rest encryption across shards & object store.
    pub key_ring: Option<KeyRing>,
    /// Whether to generate semantic sketch embeddings during bulk ingest (default `true`).
    pub auto_sketch_embeddings: bool,
    /// Whether to run `verify_integrity()` on every converted shard before completion (default `true`).
    pub verify_integrity: bool,
}

impl Default for BulkConvertConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 16);
        Self {
            span_files: Vec::new(),
            companion_files: Vec::new(),
            num_shards: 4,
            out_dir: None,
            object_store: None,
            scratch_dir: None,
            cutoff_ts: None,
            workers: cpus,
            parse_batch_lines: 4_096,
            parse_batch_bytes: 16 * 1024 * 1024,
            segment_rows: 32_768,
            segment_bytes: 128 * 1024 * 1024,
            compression_profile: CompressionProfile::Balanced,
            key_ring: None,
            auto_sketch_embeddings: true,
            verify_integrity: true,
        }
    }
}

/// Top-N project skew entry in [`BulkConvertReport`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectSpanCount {
    pub project_id: String,
    pub spans: u64,
    pub share_pct: f64,
}

/// Companion table conversion counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompanionTableStats {
    pub source_table: String,
    pub target_table: String,
    pub rows_kept: u64,
    pub rows_dropped_after_cutoff: u64,
    pub raw_bytes: u64,
    pub min_ts_ns: Option<u64>,
    pub max_ts_ns: Option<u64>,
}

/// Per-shard watermark & integrity summary persisted inside `cutoff_manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardWatermark {
    pub shard_id: usize,
    pub local_dir: Option<String>,
    pub object_store_prefix: Option<String>,
    pub spans_kept: u64,
    pub spans_dropped_after_cutoff: u64,
    pub unique_traces: u64,
    pub companion_rows_kept: BTreeMap<String, u64>,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub min_ts_ns: Option<u64>,
    pub max_ts_ns: Option<u64>,
    pub cdc_catchup_watermark_ns: Option<u64>,
    pub columnar_segments: usize,
    pub manifest_epoch: Option<u64>,
    pub published_objects: usize,
    pub integrity_ok: bool,
    /// On-disk bytes of this shard by component. Reported by [`BulkConvertReport::to_json`]
    /// only; `cutoff_manifest.json` does not carry it.
    pub storage_breakdown: StorageBreakdown,
}

/// On-disk bytes of a converted shard (or the sum over shards), split by component.
///
/// Every file in the shard directory counts in exactly one component, so the components always
/// sum to [`StorageBreakdown::total`], the shard's `compressed_bytes`. A file is classified by its
/// top-level directory (`chunks/` and `merkle_idx/` are the Merkle-DAG, `wal/` the write-ahead
/// log, `eval_lsm/` the eval score LSM) and otherwise by its extension; `.didx` disk-index runs
/// have their own component wherever they are. The header, footer directory and trailer of each
/// `.tseg` and `.ctseg` file count in `segment_frames`, the rest of the file in its own
/// component.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageBreakdown {
    /// Span columnar segments (`.tseg`), without their frames.
    pub column_segments: u64,
    /// Headers, footer directories and trailers of `.tseg` and `.ctseg` files: a fixed cost
    /// per segment plus one footer entry per section or column.
    pub segment_frames: u64,
    /// Companion and custom table segments (`.ctseg`), without their frames.
    pub table_segments: u64,
    /// Sorted-string tables (`.tsst`, `.sst`).
    pub table_sstables: u64,
    /// Full-text index files (`.tidx`, `.ctidx`, for example `segments/*.tidx` and
    /// `indexes/fulltext.tidx`), except Merkle-DAG pack directories (`pack_*.tidx`).
    pub text_index: u64,
    /// Vector index files for embeddings (`.tivf`, `.thnsw`).
    pub vector_index: u64,
    /// Merkle-DAG packfiles and their indexes other than `.didx` runs (`chunks/`, `merkle_idx/`,
    /// `.pak`, `.tpak`, `pack_*.tidx`).
    pub merkle_dag: u64,
    /// Disk hash index runs (`.didx`), for example the Merkle-DAG chunk and node location
    /// indexes under `chunks/merkle_idx/`.
    pub disk_index: u64,
    /// Eval score LSM files (`eval_lsm/`).
    pub eval_lsm: u64,
    /// Write-ahead log files left after the final flush (`wal/`, `.wal`).
    pub wal: u64,
    /// Deletion vectors (`.tdv`).
    pub deletion_vectors: u64,
    /// Every other file: manifests, metadata and any file type not listed above.
    pub other: u64,
}

impl StorageBreakdown {
    /// Sum of all components.
    pub fn total(&self) -> u64 {
        self.components()
            .iter()
            .fold(0u64, |acc, &(_, v)| acc.saturating_add(v))
    }

    /// `(json_key, bytes)` for every component, in a fixed order.
    pub fn components(&self) -> [(&'static str, u64); 12] {
        [
            ("column_segments_bytes", self.column_segments),
            ("segment_frames_bytes", self.segment_frames),
            ("table_segments_bytes", self.table_segments),
            ("table_sstables_bytes", self.table_sstables),
            ("text_index_bytes", self.text_index),
            ("vector_index_bytes", self.vector_index),
            ("merkle_dag_bytes", self.merkle_dag),
            ("disk_index_bytes", self.disk_index),
            ("eval_lsm_bytes", self.eval_lsm),
            ("wal_bytes", self.wal),
            ("deletion_vectors_bytes", self.deletion_vectors),
            ("other_bytes", self.other),
        ]
    }

    /// Add `len` bytes of the file at `rel`, a path relative to the shard directory.
    pub fn add_file(&mut self, rel: &Path, len: u64) {
        self.add_file_with_frame(rel, len, 0);
    }

    /// Add `len` bytes of the file at `rel`, a path relative to the shard directory. For a
    /// `.tseg` or `.ctseg` file, `frame_bytes` of them (at most `len`) are its header, footer
    /// directory and trailer and count in `segment_frames`; for any other file `frame_bytes` is
    /// ignored.
    pub fn add_file_with_frame(&mut self, rel: &Path, len: u64, frame_bytes: u64) {
        let (slot, is_segment) = self.slot_for(rel);
        let frame = if is_segment { frame_bytes.min(len) } else { 0 };
        *slot = slot.saturating_add(len - frame);
        self.segment_frames = self.segment_frames.saturating_add(frame);
    }

    /// The component a file at `rel` counts in, and whether it is a `.tseg` or `.ctseg` file.
    fn slot_for(&mut self, rel: &Path) -> (&mut u64, bool) {
        let top = rel
            .components()
            .next()
            .and_then(|c| c.as_os_str().to_str())
            .unwrap_or("");
        let is_nested = rel.components().nth(1).is_some();
        let ext = rel.extension().and_then(|e| e.to_str()).unwrap_or("");
        // Merkle-DAG pack directories are `pack_*.tidx`; every other `.tidx` is a text index.
        let is_pack_index = rel
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("pack_"));
        // `.didx` runs come before the directory rules: the Merkle-DAG keeps them under
        // `chunks/merkle_idx/`.
        match (is_nested, top, ext) {
            (_, _, "didx") => (&mut self.disk_index, false),
            (true, "chunks" | "merkle_idx", _) => (&mut self.merkle_dag, false),
            (true, "wal", _) => (&mut self.wal, false),
            (true, "eval_lsm", _) => (&mut self.eval_lsm, false),
            (_, _, "tidx") if is_pack_index => (&mut self.merkle_dag, false),
            (_, _, "tseg") => (&mut self.column_segments, true),
            (_, _, "ctseg") => (&mut self.table_segments, true),
            (_, _, "tsst" | "sst") => (&mut self.table_sstables, false),
            (_, _, "tidx" | "ctidx") => (&mut self.text_index, false),
            (_, _, "tivf" | "thnsw") => (&mut self.vector_index, false),
            (_, _, "pak" | "tpak") => (&mut self.merkle_dag, false),
            (_, _, "wal") => (&mut self.wal, false),
            (_, _, "tdv") => (&mut self.deletion_vectors, false),
            _ => (&mut self.other, false),
        }
    }

    /// Add every component of `other` to this breakdown.
    pub fn add(&mut self, other: &StorageBreakdown) {
        self.column_segments = self.column_segments.saturating_add(other.column_segments);
        self.segment_frames = self.segment_frames.saturating_add(other.segment_frames);
        self.table_segments = self.table_segments.saturating_add(other.table_segments);
        self.table_sstables = self.table_sstables.saturating_add(other.table_sstables);
        self.text_index = self.text_index.saturating_add(other.text_index);
        self.vector_index = self.vector_index.saturating_add(other.vector_index);
        self.merkle_dag = self.merkle_dag.saturating_add(other.merkle_dag);
        self.disk_index = self.disk_index.saturating_add(other.disk_index);
        self.eval_lsm = self.eval_lsm.saturating_add(other.eval_lsm);
        self.wal = self.wal.saturating_add(other.wal);
        self.deletion_vectors = self.deletion_vectors.saturating_add(other.deletion_vectors);
        self.other = self.other.saturating_add(other.other);
    }

    /// JSON object with every component, `total_bytes`, and `excluding_text_index_bytes` (the
    /// total without the text index, for comparisons with engines that store no text index).
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        for (key, bytes) in self.components() {
            m.insert(key.to_string(), JsonValue::Int(bytes as i64));
        }
        let total = self.total();
        m.insert("total_bytes".into(), JsonValue::Int(total as i64));
        m.insert(
            "excluding_text_index_bytes".into(),
            JsonValue::Int(total.saturating_sub(self.text_index) as i64),
        );
        JsonValue::Object(m)
    }
}

/// Structured conversion summary returned by [`bulk_convert`] and emitted as JSON by the CLI.
#[derive(Debug, Clone)]
pub struct BulkConvertReport {
    pub num_shards: usize,
    pub spans_converted: u64,
    pub spans_dropped_after_cutoff: u64,
    pub companion_rows_converted: u64,
    pub companion_rows_dropped_after_cutoff: u64,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub ratio: f64,
    pub elapsed_secs: f64,
    pub spans_per_sec: f64,
    pub min_ts_ns: Option<u64>,
    pub max_ts_ns: Option<u64>,
    pub cutoff_ts: Option<String>,
    pub cutoff_ts_ns: Option<u64>,
    pub per_shard_counts: Vec<u64>,
    pub per_project_top10: Vec<ProjectSpanCount>,
    pub companion_tables: BTreeMap<String, CompanionTableStats>,
    pub shards: Vec<ShardWatermark>,
    pub cutoff_manifest_path: Option<PathBuf>,
    pub cutoff_manifest_object_key: Option<String>,
    /// On-disk bytes of all shards by component; its total equals `compressed_bytes`.
    pub storage_breakdown: StorageBreakdown,
}

impl BulkConvertReport {
    /// Serialize the structured conversion summary report as canonical JSON.
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("num_shards".into(), JsonValue::Int(self.num_shards as i64));
        m.insert(
            "spans_converted".into(),
            JsonValue::Int(self.spans_converted as i64),
        );
        m.insert(
            "spans_dropped_after_cutoff".into(),
            JsonValue::Int(self.spans_dropped_after_cutoff as i64),
        );
        m.insert(
            "companion_rows_converted".into(),
            JsonValue::Int(self.companion_rows_converted as i64),
        );
        m.insert(
            "companion_rows_dropped_after_cutoff".into(),
            JsonValue::Int(self.companion_rows_dropped_after_cutoff as i64),
        );
        m.insert("raw_bytes".into(), JsonValue::Int(self.raw_bytes as i64));
        m.insert(
            "compressed_bytes".into(),
            JsonValue::Int(self.compressed_bytes as i64),
        );
        m.insert("ratio".into(), JsonValue::Float(round3(self.ratio)));
        m.insert(
            "elapsed_secs".into(),
            JsonValue::Float(round3(self.elapsed_secs)),
        );
        m.insert(
            "spans_per_sec".into(),
            JsonValue::Float(round2(self.spans_per_sec)),
        );
        m.insert(
            "per_shard_counts".into(),
            JsonValue::Array(
                self.per_shard_counts
                    .iter()
                    .map(|&c| JsonValue::Int(c as i64))
                    .collect(),
            ),
        );
        m.insert(
            "per_project_top10".into(),
            JsonValue::Array(
                self.per_project_top10
                    .iter()
                    .map(|p| {
                        let mut pm = BTreeMap::new();
                        pm.insert("project_id".into(), JsonValue::String(p.project_id.clone()));
                        pm.insert("spans".into(), JsonValue::Int(p.spans as i64));
                        pm.insert("share_pct".into(), JsonValue::Float(round2(p.share_pct)));
                        JsonValue::Object(pm)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "cutoff_ts".into(),
            match &self.cutoff_ts {
                Some(s) => JsonValue::String(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "cutoff_ts_ns".into(),
            match self.cutoff_ts_ns {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "min_ts_ns".into(),
            match self.min_ts_ns {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "max_ts_ns".into(),
            match self.max_ts_ns {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "companion_tables".into(),
            companion_stats_map_to_json(&self.companion_tables),
        );
        m.insert("shards".into(), shards_to_json(&self.shards));
        m.insert("storage_breakdown".into(), self.storage_breakdown.to_json());
        m.insert(
            "shard_storage_breakdown".into(),
            JsonValue::Array(
                self.shards
                    .iter()
                    .map(|sw| {
                        let mut j = sw.storage_breakdown.to_json();
                        if let JsonValue::Object(ref mut o) = j {
                            o.insert("shard_id".into(), JsonValue::Int(sw.shard_id as i64));
                        }
                        j
                    })
                    .collect(),
            ),
        );
        if let Some(ref p) = self.cutoff_manifest_path {
            m.insert(
                "cutoff_manifest_path".into(),
                JsonValue::String(p.to_string_lossy().to_string()),
            );
        }
        if let Some(ref k) = self.cutoff_manifest_object_key {
            m.insert(
                "cutoff_manifest_object_key".into(),
                JsonValue::String(k.clone()),
            );
        }
        JsonValue::Object(m)
    }

    /// Build the `cutoff_manifest.json` payload for zero-gap CDC catch-up.
    pub fn cutoff_manifest_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema_version".into(), JsonValue::Int(1));
        m.insert(
            "generated_at_ns".into(),
            JsonValue::Int(now_unix_nanos() as i64),
        );
        m.insert(
            "routing_strategy".into(),
            JsonValue::String(format!(
                "consistent_hash_ring(vnodes={DEFAULT_VNODES_PER_SHARD}, key=canonical(trace_id|project_id))"
            )),
        );
        m.insert("num_shards".into(), JsonValue::Int(self.num_shards as i64));
        m.insert(
            "cutoff_ts".into(),
            match &self.cutoff_ts {
                Some(s) => JsonValue::String(s.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "cutoff_ts_ns".into(),
            match self.cutoff_ts_ns {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "spans_converted".into(),
            JsonValue::Int(self.spans_converted as i64),
        );
        m.insert(
            "spans_dropped_after_cutoff".into(),
            JsonValue::Int(self.spans_dropped_after_cutoff as i64),
        );
        m.insert(
            "companion_rows_converted".into(),
            JsonValue::Int(self.companion_rows_converted as i64),
        );
        m.insert(
            "companion_rows_dropped_after_cutoff".into(),
            JsonValue::Int(self.companion_rows_dropped_after_cutoff as i64),
        );
        m.insert("raw_bytes".into(), JsonValue::Int(self.raw_bytes as i64));
        m.insert(
            "compressed_bytes".into(),
            JsonValue::Int(self.compressed_bytes as i64),
        );
        m.insert("ratio".into(), JsonValue::Float(round3(self.ratio)));
        m.insert(
            "min_ts_ns".into(),
            match self.min_ts_ns {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "max_ts_ns".into(),
            match self.max_ts_ns {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "cdc_catchup_start_ns".into(),
            match self.cutoff_ts_ns.or(self.max_ts_ns) {
                Some(ns) => JsonValue::Int(ns as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "companion_tables".into(),
            companion_stats_map_to_json(&self.companion_tables),
        );
        m.insert("shards".into(), shards_to_json(&self.shards));
        JsonValue::Object(m)
    }
}

fn companion_stats_map_to_json(map: &BTreeMap<String, CompanionTableStats>) -> JsonValue {
    let mut out = BTreeMap::new();
    for (k, st) in map {
        let mut tm = BTreeMap::new();
        tm.insert(
            "source_table".into(),
            JsonValue::String(st.source_table.clone()),
        );
        tm.insert(
            "target_table".into(),
            JsonValue::String(st.target_table.clone()),
        );
        tm.insert("rows_kept".into(), JsonValue::Int(st.rows_kept as i64));
        tm.insert(
            "rows_dropped_after_cutoff".into(),
            JsonValue::Int(st.rows_dropped_after_cutoff as i64),
        );
        tm.insert("raw_bytes".into(), JsonValue::Int(st.raw_bytes as i64));
        tm.insert(
            "min_ts_ns".into(),
            st.min_ts_ns
                .map(|v| JsonValue::Int(v as i64))
                .unwrap_or(JsonValue::Null),
        );
        tm.insert(
            "max_ts_ns".into(),
            st.max_ts_ns
                .map(|v| JsonValue::Int(v as i64))
                .unwrap_or(JsonValue::Null),
        );
        out.insert(k.clone(), JsonValue::Object(tm));
    }
    JsonValue::Object(out)
}

fn shards_to_json(shards: &[ShardWatermark]) -> JsonValue {
    JsonValue::Array(
        shards
            .iter()
            .map(|sw| {
                let mut sm = BTreeMap::new();
                sm.insert("shard_id".into(), JsonValue::Int(sw.shard_id as i64));
                if let Some(ref d) = sw.local_dir {
                    sm.insert("local_dir".into(), JsonValue::String(d.clone()));
                }
                if let Some(ref p) = sw.object_store_prefix {
                    sm.insert("object_store_prefix".into(), JsonValue::String(p.clone()));
                }
                sm.insert("spans_kept".into(), JsonValue::Int(sw.spans_kept as i64));
                sm.insert(
                    "spans_dropped_after_cutoff".into(),
                    JsonValue::Int(sw.spans_dropped_after_cutoff as i64),
                );
                sm.insert(
                    "unique_traces".into(),
                    JsonValue::Int(sw.unique_traces as i64),
                );
                let mut cmap = BTreeMap::new();
                for (tbl, &cnt) in &sw.companion_rows_kept {
                    cmap.insert(tbl.clone(), JsonValue::Int(cnt as i64));
                }
                sm.insert("companion_rows_kept".into(), JsonValue::Object(cmap));
                sm.insert("raw_bytes".into(), JsonValue::Int(sw.raw_bytes as i64));
                sm.insert(
                    "compressed_bytes".into(),
                    JsonValue::Int(sw.compressed_bytes as i64),
                );
                sm.insert(
                    "min_ts_ns".into(),
                    sw.min_ts_ns
                        .map(|v| JsonValue::Int(v as i64))
                        .unwrap_or(JsonValue::Null),
                );
                sm.insert(
                    "max_ts_ns".into(),
                    sw.max_ts_ns
                        .map(|v| JsonValue::Int(v as i64))
                        .unwrap_or(JsonValue::Null),
                );
                sm.insert(
                    "cdc_catchup_watermark_ns".into(),
                    sw.cdc_catchup_watermark_ns
                        .map(|v| JsonValue::Int(v as i64))
                        .unwrap_or(JsonValue::Null),
                );
                sm.insert(
                    "columnar_segments".into(),
                    JsonValue::Int(sw.columnar_segments as i64),
                );
                if let Some(ep) = sw.manifest_epoch {
                    sm.insert("manifest_epoch".into(), JsonValue::Int(ep as i64));
                }
                if sw.published_objects > 0 {
                    sm.insert(
                        "published_objects".into(),
                        JsonValue::Int(sw.published_objects as i64),
                    );
                }
                sm.insert("integrity_ok".into(), JsonValue::Bool(sw.integrity_ok));
                JsonValue::Object(sm)
            })
            .collect(),
    )
}

/// Deterministic skew-proof shard routing aligned 100% with live Coordinator
/// [`ConsistentHashRing::for_shard_count`] (`DEFAULT_VNODES_PER_SHARD = 128`):
/// - Routes by canonicalized `trace_id` when non-empty/non-zero (falling back to `project_id`)
///   so offline bulk-converted shards (`shard_0..shard_{N-1}`) match live Coordinator
///   single-shard `WHERE trace_id = '...'` routing identically!
/// - Even when a mega-elephant single customer holds 50%+ of all spans, its traces distribute
///   uniformly (~1/N each) across ALL `num_shards` while every span of a trace stays on ONE shard!
pub fn compound_shard_for(project_id: &str, trace_id: &str, num_shards: usize) -> usize {
    use std::sync::{OnceLock, RwLock};
    if num_shards <= 1 {
        return 0;
    }
    static RING_CACHE: OnceLock<RwLock<HashMap<usize, Arc<ConsistentHashRing>>>> = OnceLock::new();
    let cache = RING_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let ring = {
        if let Ok(r) = cache.read()
            && let Some(found) = r.get(&num_shards)
        {
            Arc::clone(found)
        } else {
            let built = Arc::new(ConsistentHashRing::for_shard_count(num_shards as u32));
            if let Ok(mut w) = cache.write() {
                w.insert(num_shards, Arc::clone(&built));
            }
            built
        }
    };
    route_with_ring(&ring, project_id, trace_id)
}

#[inline]
fn route_with_ring(ring: &ConsistentHashRing, project_id: &str, trace_id: &str) -> usize {
    let tid = (!trace_id.trim().is_empty()).then_some(trace_id);
    let pid = (!project_id.trim().is_empty()).then_some(project_id);
    ring.route_span(tid, pid)
        .map(|sg| sg.shard_id as usize)
        .unwrap_or(0)
}

/// Parse `--cutoff-ts <ISO8601|unix_ns>` into Unix nanoseconds.
pub fn parse_cutoff_ts(raw: &str) -> Result<u64> {
    parse_timestamp_str_to_ns(raw).ok_or_else(|| {
        DbError::InvalidArgument(format!(
            "invalid --cutoff-ts '{raw}' (expected ISO-8601 like 2026-12-01T00:00:00Z or unix_ns)"
        ))
    })
}

/// Auto-discover span and companion `.jsonl` / `.jsonl.zst` export files inside `dir`.
pub fn discover_export_files(dir: &Path) -> Result<(Vec<PathBuf>, Vec<CompanionTableInput>)> {
    if !dir.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "input directory '{}' does not exist or is not a directory",
            dir.display()
        )));
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_file() {
            entries.push(p);
        }
    }
    entries.sort();

    let mut span_files = Vec::new();
    let mut companion_files = Vec::new();

    for path in entries {
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let low = fname.to_ascii_lowercase();
        let stem = if let Some(s) = low.strip_suffix(".jsonl.zst") {
            s
        } else if let Some(s) = low.strip_suffix(".jsonl.zstd") {
            s
        } else if let Some(s) = low.strip_suffix(".ndjson.zst") {
            s
        } else if let Some(s) = low.strip_suffix(".jsonl") {
            s
        } else if let Some(s) = low.strip_suffix(".ndjson") {
            s
        } else {
            continue;
        };

        if stem == "spans"
            || stem.starts_with("spans_")
            || stem.starts_with("spans-")
            || stem == "observations"
            || stem.starts_with("observations_")
            || stem.starts_with("tracer_observation_span")
        {
            span_files.push(path);
        } else if let Some(tbl) = match_known_companion_stem(stem) {
            companion_files.push(CompanionTableInput {
                table: tbl.to_string(),
                path,
            });
        }
    }
    Ok((span_files, companion_files))
}

fn match_known_companion_stem(stem: &str) -> Option<&'static str> {
    const KNOWN: &[&str] = &[
        "tracer_eval_logger_v2",
        "tracer_eval_logger",
        "trace_sessions",
        "trace_session",
        "tracer_trace",
        "traces_v2",
        "traces",
        "end_users",
        "model_hub_cell",
        "usage_apicalllog",
        "trajectory_items",
        "scores",
    ];
    for &name in KNOWN {
        if stem == name
            || stem.starts_with(&format!("{name}_"))
            || stem.starts_with(&format!("{name}-"))
        {
            return Some(name);
        }
    }
    None
}

/// Resolve the target TrajectDB custom table name and canonical schema for a companion export.
/// Maps ClickHouse `traces` directly to physical custom table `traces` (matching migration
/// `015_traces_and_trace_dict.sql` and coexisting cleanly with TrajectDB's virtual `traces` rollup
/// via [`CustomTableStore::create_table_allow_traces`]).
pub fn companion_table_schema(source_table: &str, sample_row: Option<&CustomRow>) -> Result<CustomTableSchema> {
    let low = source_table.trim().to_ascii_lowercase();
    let schema = match low.as_str() {
        "traces" => {
            let mut s = CustomTableSchema::futureagi_traces_v2();
            s.name = "traces".to_string();
            s
        }
        "traces_v2" => CustomTableSchema::futureagi_traces_v2(),
        "tracer_trace" => CustomTableSchema::futureagi_tracer_trace(),
        "trace_sessions" => CustomTableSchema::futureagi_trace_sessions_v2(),
        "trace_session" => CustomTableSchema::futureagi_trace_session(),
        "tracer_eval_logger" => CustomTableSchema::futureagi_tracer_eval_logger(),
        "tracer_eval_logger_v2" => schema_tracer_eval_logger_v2(),
        "end_users" => schema_end_users(),
        "model_hub_cell" => schema_model_hub_cell(),
        "usage_apicalllog" => schema_usage_apicalllog(),
        "trajectory_items" => schema_trajectory_items(),
        other => {
            if is_reserved_table_name(other) {
                return Err(DbError::InvalidArgument(format!(
                    "companion table '{source_table}' conflicts with reserved built-in table name"
                )));
            }
            infer_generic_custom_schema(other, sample_row)?
        }
    };
    Ok(schema.with_allow_extra_columns(true))
}

fn schema_end_users() -> CustomTableSchema {
    CustomTableSchema::new(
        "end_users",
        vec![
            CustomColDef::new("project_id", CustomColType::Uuid),
            CustomColDef::new("end_user_id", CustomColType::Uuid),
            CustomColDef::new("organization_id", CustomColType::Uuid).with_default(
                JsonValue::String("00000000-0000-0000-0000-000000000000".into()),
            ),
            CustomColDef::new("user_id", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new(
                "user_id_type",
                CustomColType::Nullable(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("user_id_hash", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new("metadata", CustomColType::String)
                .with_default(JsonValue::String("{}".into())),
            CustomColDef::new("first_seen", CustomColType::DateTime64(6)),
            CustomColDef::new("version", CustomColType::DateTime64(6))
                .with_default_expr("now64(6, 'UTC')"),
            CustomColDef::new("_version", CustomColType::UInt64).with_default(JsonValue::Int(1)),
            CustomColDef::new("is_deleted", CustomColType::UInt64)
                .with_default(JsonValue::Int(0)),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("version".into()),
            is_deleted_col: Some("is_deleted".into()),
        },
        vec!["project_id".into(), "end_user_id".into()],
    )
}

fn schema_tracer_eval_logger_v2() -> CustomTableSchema {
    let mut s = CustomTableSchema::futureagi_tracer_eval_logger();
    s.name = "tracer_eval_logger_v2".to_string();
    s.engine = CustomTableEngine::ReplacingMergeTree {
        version_col: Some("_version".into()),
        is_deleted_col: Some("is_deleted".into()),
    };
    s
}

fn schema_model_hub_cell() -> CustomTableSchema {
    CustomTableSchema::new(
        "model_hub_cell",
        vec![
            CustomColDef::new("id", CustomColType::Uuid),
            CustomColDef::new("dataset_id", CustomColType::Uuid),
            CustomColDef::new("column_id", CustomColType::Uuid),
            CustomColDef::new("row_id", CustomColType::Uuid),
            CustomColDef::new("value", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new("value_infos", CustomColType::String)
                .with_default(JsonValue::String("[]".into())),
            CustomColDef::new("feedback_info", CustomColType::String)
                .with_default(JsonValue::String("{}".into())),
            CustomColDef::new("status", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new("column_metadata", CustomColType::String)
                .with_default(JsonValue::String("{}".into())),
            CustomColDef::new(
                "prompt_tokens",
                CustomColType::Nullable(Box::new(CustomColType::UInt32)),
            ),
            CustomColDef::new(
                "completion_tokens",
                CustomColType::Nullable(Box::new(CustomColType::UInt32)),
            ),
            CustomColDef::new(
                "response_time",
                CustomColType::Nullable(Box::new(CustomColType::Float64)),
            ),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
            CustomColDef::new("updated_at", CustomColType::DateTime64(6)),
            CustomColDef::new("deleted", CustomColType::UInt8).with_default(JsonValue::Int(0)),
            CustomColDef::new(
                "deleted_at",
                CustomColType::Nullable(Box::new(CustomColType::DateTime64(3))),
            ),
            CustomColDef::new("_peerdb_synced_at", CustomColType::DateTime64(6)),
            CustomColDef::new("_peerdb_is_deleted", CustomColType::Int8)
                .with_default(JsonValue::Int(0)),
            CustomColDef::new("_peerdb_version", CustomColType::Int64)
                .with_default(JsonValue::Int(0)),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_peerdb_version".into()),
            is_deleted_col: Some("_peerdb_is_deleted".into()),
        },
        vec!["dataset_id".into(), "column_id".into(), "row_id".into()],
    )
}

fn schema_usage_apicalllog() -> CustomTableSchema {
    CustomTableSchema::new(
        "usage_apicalllog",
        vec![
            CustomColDef::new("id", CustomColType::Int64).with_default(JsonValue::Int(0)),
            CustomColDef::new("log_id", CustomColType::Uuid),
            CustomColDef::new("organization_id", CustomColType::Uuid),
            CustomColDef::new(
                "workspace_id",
                CustomColType::Nullable(Box::new(CustomColType::Uuid)),
            ),
            CustomColDef::new(
                "user_id",
                CustomColType::Nullable(Box::new(CustomColType::Uuid)),
            ),
            CustomColDef::new(
                "api_call_type_id",
                CustomColType::Nullable(Box::new(CustomColType::Int64)),
            ),
            CustomColDef::new("cost", CustomColType::Float64).with_default(JsonValue::Float(0.0)),
            CustomColDef::new("deducted_cost", CustomColType::Float64)
                .with_default(JsonValue::Float(0.0)),
            CustomColDef::new(
                "status",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            )
            .with_default(JsonValue::String("not_started".into())),
            CustomColDef::new(
                "refund_parent_id",
                CustomColType::Nullable(Box::new(CustomColType::String)),
            ),
            CustomColDef::new(
                "reference_id",
                CustomColType::Nullable(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("config", CustomColType::String)
                .with_default(JsonValue::String("{}".into())),
            CustomColDef::new(
                "input_token_count",
                CustomColType::Nullable(Box::new(CustomColType::UInt32)),
            ),
            CustomColDef::new(
                "source",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            )
            .with_default(JsonValue::String(String::new())),
            CustomColDef::new("source_id", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new("deleted", CustomColType::UInt8).with_default(JsonValue::Int(0)),
            CustomColDef::new(
                "deleted_at",
                CustomColType::Nullable(Box::new(CustomColType::DateTime64(6))),
            ),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
            CustomColDef::new("updated_at", CustomColType::DateTime64(6)),
            CustomColDef::new("_peerdb_synced_at", CustomColType::DateTime64(6)),
            CustomColDef::new("_peerdb_is_deleted", CustomColType::UInt8)
                .with_default(JsonValue::Int(0)),
            CustomColDef::new("_peerdb_version", CustomColType::Int64)
                .with_default(JsonValue::Int(0)),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_peerdb_version".into()),
            is_deleted_col: Some("_peerdb_is_deleted".into()),
        },
        vec!["organization_id".into(), "created_at".into(), "id".into()],
    )
}

fn schema_trajectory_items() -> CustomTableSchema {
    CustomTableSchema::new(
        "trajectory_items",
        vec![
            CustomColDef::new("project_id", CustomColType::Uuid),
            CustomColDef::new("scope_id", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new("item_hash", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new(
                "item_type",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            )
            .with_default(JsonValue::String("raw".into())),
            CustomColDef::new(
                "role",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            )
            .with_default(JsonValue::String(String::new())),
            CustomColDef::new("content", CustomColType::String)
                .with_default(JsonValue::String(String::new())),
            CustomColDef::new("persisted_at", CustomColType::DateTime64(6))
                .with_default_expr("now64(6, 'UTC')"),
            CustomColDef::new("first_seen_at", CustomColType::DateTime64(6))
                .with_default_expr("now64(6, 'UTC')"),
            CustomColDef::new("_version", CustomColType::UInt64).with_default(JsonValue::Int(1)),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_version".into()),
            is_deleted_col: None,
        },
        vec!["project_id".into(), "scope_id".into(), "item_hash".into()],
    )
}

fn infer_generic_custom_schema(
    name: &str,
    sample_row: Option<&CustomRow>,
) -> Result<CustomTableSchema> {
    let mut cols = Vec::new();
    if let Some(row) = sample_row {
        for (k, v) in row {
            let ty = match v {
                JsonValue::Int(_) => CustomColType::Nullable(Box::new(CustomColType::Int64)),
                JsonValue::Float(_) => CustomColType::Nullable(Box::new(CustomColType::Float64)),
                JsonValue::Bool(_) => CustomColType::Nullable(Box::new(CustomColType::Bool)),
                _ => CustomColType::Nullable(Box::new(CustomColType::String)),
            };
            cols.push(CustomColDef::new(k.clone(), ty));
        }
    }
    if cols.is_empty() {
        cols.push(CustomColDef::new(
            "id",
            CustomColType::Nullable(Box::new(CustomColType::String)),
        ));
    }
    let order_key = cols
        .iter()
        .find(|c| c.name == "project_id" || c.name == "id")
        .unwrap_or(&cols[0])
        .name
        .clone();
    Ok(CustomTableSchema::new(
        name,
        cols,
        CustomTableEngine::MergeTree,
        vec![order_key],
    ))
}

enum ShardMsg {
    Spans(Vec<Span>),
    Scores(Vec<EvalScore>),
    EnsureCompanionTable(Box<CustomTableSchema>),
    CompanionRows { table: String, rows: Vec<CustomRow> },
}

struct ShardWorkerResult {
    shard_id: usize,
    shard_dir: PathBuf,
    unique_traces: u64,
    columnar_segments: usize,
    compressed_bytes: u64,
    integrity_ok: bool,
    storage_breakdown: StorageBreakdown,
}

#[derive(Default)]
struct ShardAccumStats {
    spans_kept: u64,
    spans_dropped_after_cutoff: u64,
    companion_rows_kept: BTreeMap<String, u64>,
    raw_bytes: u64,
    min_ts_ns: Option<u64>,
    max_ts_ns: Option<u64>,
}

impl ShardAccumStats {
    fn record_ts(&mut self, ts: u64) {
        if ts == 0 {
            return;
        }
        self.min_ts_ns = Some(self.min_ts_ns.map_or(ts, |m| m.min(ts)));
        self.max_ts_ns = Some(self.max_ts_ns.map_or(ts, |m| m.max(ts)));
    }
}

/// Execute the high-throughput multi-shard bulk conversion pipeline.
pub fn bulk_convert(cfg: &BulkConvertConfig) -> Result<BulkConvertReport> {
    if cfg.num_shards == 0 {
        return Err(DbError::InvalidArgument(
            "num_shards must be >= 1".into(),
        ));
    }
    if cfg.out_dir.is_none() && cfg.object_store.is_none() {
        return Err(DbError::InvalidArgument(
            "bulk_convert requires --out-dir and/or --object-store / --gcs-out".into(),
        ));
    }
    if cfg.span_files.is_empty() && cfg.companion_files.is_empty() {
        return Err(DbError::InvalidArgument(
            "bulk_convert requires at least one span or companion input file".into(),
        ));
    }
    let cutoff_ts_ns = match cfg.cutoff_ts.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(parse_cutoff_ts(raw)?),
        _ => None,
    };

    let started = Instant::now();
    let num_shards = cfg.num_shards;
    let workers = cfg.workers.clamp(1, 32);

    // Resolve working shard root (persistent `--out-dir` or temporary scratch dir when GCS-only).
    let (work_root, cleanup_scratch) = if let Some(ref out_dir) = cfg.out_dir {
        fs::create_dir_all(out_dir)?;
        (out_dir.clone(), false)
    } else {
        let base = cfg
            .scratch_dir
            .clone()
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!(
            "trajectdb-bulk-convert-{}-{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir)?;
        (dir, true)
    };

    let run_res = run_bulk_convert_inner(cfg, &work_root, cutoff_ts_ns, num_shards, workers, started);
    if cleanup_scratch {
        let _ = fs::remove_dir_all(&work_root);
    }
    run_res
}

fn run_bulk_convert_inner(
    cfg: &BulkConvertConfig,
    work_root: &Path,
    cutoff_ts_ns: Option<u64>,
    num_shards: usize,
    workers: usize,
    started: Instant,
) -> Result<BulkConvertReport> {
    // Spawn `N` dedicated per-shard `TrajectDb` writers with bounded backpressure channels.
    // Serialize companion table compaction and `verify_integrity()` across shards so 8+ shards
    // never load 8 full tables or scrub gigabytes of `.tseg`/`.pak`/`.tidx` simultaneously!
    let verify_gate = Arc::new(std::sync::Mutex::new(()));
    let compact_gate = Arc::new(std::sync::Mutex::new(()));
    let mut senders: Vec<Option<mpsc::SyncSender<ShardMsg>>> = Vec::with_capacity(num_shards);
    let mut worker_handles = Vec::with_capacity(num_shards);

    for shard_id in 0..num_shards {
        let shard_dir = work_root.join(format!("shard_{shard_id}"));
        fs::create_dir_all(&shard_dir)?;
        let (tx, rx) = mpsc::sync_channel::<ShardMsg>(4);
        senders.push(Some(tx));

        let mut db_cfg = DbConfig::new(&shard_dir);
        db_cfg.node_id = format!("shard-{shard_id}");
        db_cfg.wal_sync_mode = SyncMode::Buffered;
        db_cfg.span_memtable_flush_rows = cfg.segment_rows.max(128);
        db_cfg.span_memtable_flush_bytes = cfg.segment_bytes.max(1024 * 1024);
        db_cfg.compression_profile = cfg.compression_profile;
        db_cfg.key_ring = cfg.key_ring.clone();
        db_cfg.auto_sketch_embeddings = cfg.auto_sketch_embeddings;
        db_cfg.async_secondary_indexing = true;
        // Disk-paged `.tidx` FST already indexes every flushed `.tseg`; skipping the 250k-doc
        // per-shard in-RAM `FullTextIndex` saves ~60-80 GiB RAM on 8-shard bulk conversions!
        db_cfg.disable_inmem_secondary_indexes = true;
        db_cfg.max_mmap_segments = 0;
        // Hold >= 16 full 16 MiB solid blocks per shard (256 MiB * 8 = 2 GiB total) so parallel
        // `.tidx` FST hydration never thrashes solid Zstd-LDM decompression during bg-flush!
        db_cfg.solid_block_cache_bytes = Some(256 * 1024 * 1024);
        db_cfg.enable_query_cache = false;
        let do_verify = cfg.verify_integrity;
        let verify_key_ring = cfg.key_ring.clone();
        let verify_gate = Arc::clone(&verify_gate);
        let compact_gate = Arc::clone(&compact_gate);
        let companion_batch_rows = cfg.segment_rows.max(65_536);
        let seg_flush_rows = cfg.segment_rows.max(128);
        // Scale per-shard staging ceiling inversely by shard count so total live staging RAM
        // across all `N` shards stays strictly bounded (~1 GiB total across the whole process)
        // while keeping project batches large enough to pack full 16 MiB solid LDM blocks!
        let proj_stage_max_bytes: usize =
            (1024 * 1024 * 1024usize / num_shards.max(1)).clamp(64 * 1024 * 1024, 256 * 1024 * 1024);
        let solid_ingest_min_bytes: usize =
            (32 * 1024 * 1024usize).min(proj_stage_max_bytes / 2).max(16 * 1024 * 1024);

        let handle = std::thread::Builder::new()
            .name(format!("bulk-shard-{shard_id}"))
            .spawn(move || -> Result<ShardWorkerResult> {
                const COMPANION_FLUSH_BYTES: usize = 32 * 1024 * 1024;
                let proj_stage_max_rows = seg_flush_rows.saturating_mul(2).max(16_384);
                let db = TrajectDb::open(db_cfg)?;
                db.custom_tables().set_memtable_max_rows(companion_batch_rows);
                let mut active_ct_table: Option<String> = None;
                let mut ct_buf: Vec<CustomRow> = Vec::new();
                let mut ct_buf_bytes = 0usize;
                let mut proj_buckets: HashMap<String, (Vec<Span>, usize)> = HashMap::new();
                let mut proj_total_rows: usize = 0;
                let mut proj_total_bytes: usize = 0;

                let ingest_span_batch = |db: &TrajectDb, mut batch: Vec<Span>, force_flush: bool| -> Result<()> {
                    if batch.is_empty() {
                        return Ok(());
                    }
                    batch.sort_unstable_by(|a, b| {
                        extract_span_project_id(a)
                            .cmp(&extract_span_project_id(b))
                            .then_with(|| a.trace_id.0.cmp(&b.trace_id.0))
                            .then_with(|| a.start_ns.cmp(&b.start_ns))
                            .then_with(|| a.span_id.0.cmp(&b.span_id.0))
                    });
                    let has_lww = batch.iter().any(|sp| {
                        sp.attributes.contains_key("_version")
                            || sp.attributes.contains_key("_peerdb_version")
                            || sp.attributes.contains_key("is_deleted")
                            || sp.attributes.contains_key("_peerdb_is_deleted")
                    });
                    if has_lww {
                        db.ingest_spans_lww(batch)?;
                    } else {
                        db.ingest_spans(batch)?;
                    }
                    if force_flush {
                        db.flush()?;
                    }
                    Ok(())
                };

                let flush_ct_buf = |db: &TrajectDb,
                                    active: &mut Option<String>,
                                    buf: &mut Vec<CustomRow>,
                                    buf_bytes: &mut usize|
                 -> Result<()> {
                    if let Some(tbl) = active.as_deref()
                        && !buf.is_empty()
                    {
                        let batch = std::mem::take(buf);
                        *buf_bytes = 0;
                        db.insert_custom_rows(tbl, batch)?;
                    }
                    Ok(())
                };

                while let Ok(msg) = rx.recv() {
                    match msg {
                        ShardMsg::Spans(batch) => {
                            if batch.is_empty() {
                                continue;
                            }
                            for sp in batch {
                                let est = sp.output_text.len()
                                    + sp.tool_args.len()
                                    + sp.tool_result.len()
                                    + sp.input_messages.iter()
                                        .map(|m| m.content.len() + 32 + m.estimated_parts_bytes())
                                        .sum::<usize>()
                                    + estimate_custom_row_bytes(&sp.attributes)
                                    + 256;
                                let pid = extract_span_project_id(&sp);
                                let entry = proj_buckets.entry(pid.clone()).or_insert_with(|| (Vec::new(), 0));
                                entry.0.push(sp);
                                entry.1 = entry.1.saturating_add(est);
                                proj_total_rows += 1;
                                proj_total_bytes = proj_total_bytes.saturating_add(est);
                                if entry.0.len() >= seg_flush_rows
                                    && let Some((spans, b_bytes)) = proj_buckets.remove(&pid)
                                {
                                    proj_total_rows = proj_total_rows.saturating_sub(spans.len());
                                    proj_total_bytes = proj_total_bytes.saturating_sub(b_bytes);
                                    ingest_span_batch(&db, spans, true)?;
                                }
                            }
                            while proj_total_rows >= proj_stage_max_rows
                                || proj_total_bytes >= proj_stage_max_bytes
                            {
                                // Gather the largest project buckets in sorted `project_id` order
                                // until we hit >= `solid_ingest_min_bytes` raw payload so
                                // prefix-sorted Zstd-LDM solid blocks achieve peak compression!
                                let mut by_size: Vec<(String, usize, usize)> = proj_buckets
                                    .iter()
                                    .map(|(k, (v, b))| (k.clone(), v.len(), *b))
                                    .collect();
                                by_size.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
                                let mut flush_batch: Vec<Span> = Vec::new();
                                let mut flush_bytes = 0usize;
                                let mut single_pure_big = false;
                                for (pid, _, _) in by_size {
                                    if let Some((spans, b_bytes)) = proj_buckets.remove(&pid) {
                                        if flush_batch.is_empty() && spans.len() >= seg_flush_rows / 2 {
                                            single_pure_big = true;
                                        }
                                        proj_total_rows = proj_total_rows.saturating_sub(spans.len());
                                        proj_total_bytes = proj_total_bytes.saturating_sub(b_bytes);
                                        flush_bytes = flush_bytes.saturating_add(b_bytes);
                                        flush_batch.extend(spans);
                                        if single_pure_big
                                            || flush_bytes >= solid_ingest_min_bytes
                                            || flush_batch.len() >= seg_flush_rows
                                        {
                                            break;
                                        }
                                    }
                                }
                                if flush_batch.is_empty() {
                                    break;
                                }
                                ingest_span_batch(&db, flush_batch, single_pure_big)?;
                            }
                        }
                        ShardMsg::Scores(scores) => {
                            if !scores.is_empty() {
                                db.put_scores(scores)?;
                            }
                        }
                        ShardMsg::EnsureCompanionTable(schema) => {
                            flush_ct_buf(&db, &mut active_ct_table, &mut ct_buf, &mut ct_buf_bytes)?;
                            db.custom_tables().create_table_allow_traces(*schema, true)?;
                        }
                        ShardMsg::CompanionRows { table, rows } => {
                            if rows.is_empty() {
                                continue;
                            }
                            if active_ct_table.as_deref() != Some(table.as_str()) {
                                flush_ct_buf(
                                    &db,
                                    &mut active_ct_table,
                                    &mut ct_buf,
                                    &mut ct_buf_bytes,
                                )?;
                                active_ct_table = Some(table.clone());
                            }
                            for r in rows {
                                ct_buf_bytes = ct_buf_bytes
                                    .saturating_add(estimate_custom_row_bytes(&r));
                                ct_buf.push(r);
                            }
                            if ct_buf.len() >= companion_batch_rows
                                || ct_buf_bytes >= COMPANION_FLUSH_BYTES
                            {
                                flush_ct_buf(
                                    &db,
                                    &mut active_ct_table,
                                    &mut ct_buf,
                                    &mut ct_buf_bytes,
                                )?;
                            }
                        }
                    }
                }
                // Drain remaining staged project buckets in sorted `project_id` order so small
                // projects share compact sorted segments with tight `project_id` min/max zone maps.
                if !proj_buckets.is_empty() {
                    let mut remaining: Vec<(String, Vec<Span>)> = proj_buckets
                        .into_iter()
                        .map(|(k, (v, _))| (k, v))
                        .collect();
                    remaining.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                    let mut tail_batch: Vec<Span> = Vec::new();
                    for (_, spans) in remaining {
                        if spans.len() >= seg_flush_rows / 4 {
                            if !tail_batch.is_empty() {
                                ingest_span_batch(&db, std::mem::take(&mut tail_batch), true)?;
                            }
                            ingest_span_batch(&db, spans, true)?;
                        } else {
                            tail_batch.extend(spans);
                            if tail_batch.len() >= seg_flush_rows {
                                ingest_span_batch(&db, std::mem::take(&mut tail_batch), true)?;
                            }
                        }
                    }
                    if !tail_batch.is_empty() {
                        ingest_span_batch(&db, tail_batch, false)?;
                    }
                }
                flush_ct_buf(&db, &mut active_ct_table, &mut ct_buf, &mut ct_buf_bytes)?;
                db.flush()?;
                db.custom_tables().flush_all()?;
                // Tenant-partition spans into pure per-project `.tseg` segments (`sa02_dir`,
                // `granule_marks`, `exact_projects`) & compact eval LSM into L1 `0xB4` `SCOL` SSTs!
                {
                    let _compact_guard = compact_gate.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = db.compact_tenant_partitioned(seg_flush_rows.max(131_072))?;
                    for tbl in db.custom_tables().list_tables()? {
                        db.custom_tables().compact_table(&tbl.name)?;
                    }
                }
                let stats = db.stats()?;
                // Release the TrajectDb handle (caches + indexes) BEFORE acquiring `verify_gate`!
                drop(db);
                let integrity_ok = if do_verify {
                    let _verify_guard = verify_gate.lock().unwrap_or_else(|e| e.into_inner());
                    let scrub = crate::storage::scrubber::scrub_directory_with_keyring(
                        &shard_dir,
                        verify_key_ring,
                    );
                    if !scrub.corruptions_found.is_empty() {
                        return Err(DbError::Corruption(format!(
                            "shard_{shard_id} failed verify_integrity: {:?}",
                            scrub.corruptions_found
                        )));
                    }
                    true
                } else {
                    true
                };
                // One walk gives both the total and its split by component.
                let storage_breakdown = compute_dir_breakdown(&shard_dir)?;
                let compressed_bytes = storage_breakdown.total();
                Ok(ShardWorkerResult {
                    shard_id,
                    shard_dir,
                    unique_traces: stats.total_traces as u64,
                    columnar_segments: stats.columnar_segments,
                    compressed_bytes,
                    integrity_ok,
                    storage_breakdown,
                })
            })
            .map_err(|e| DbError::Io(std::io::Error::other(format!("spawn shard worker: {e}"))))?;
        worker_handles.push(handle);
    }

    let mut shard_accum: Vec<ShardAccumStats> = (0..num_shards)
        .map(|_| ShardAccumStats::default())
        .collect();
    let mut project_counts: HashMap<String, u64> = HashMap::new();
    let mut spans_converted = 0u64;
    let mut spans_dropped_after_cutoff = 0u64;
    let mut companion_rows_converted = 0u64;
    let mut companion_rows_dropped_after_cutoff = 0u64;
    let mut total_raw_bytes = 0u64;
    let mut global_min_ts: Option<u64> = None;
    let mut global_max_ts: Option<u64> = None;
    let mut companion_stats_map: BTreeMap<String, CompanionTableStats> = BTreeMap::new();

    let ring = ConsistentHashRing::for_shard_count(num_shards as u32);

    // ── Phase 1: Stream & parallel-convert span JSONEachRow files ───────────────────────────────
    let span_res: Result<()> = (|| {
        for path in &cfg.span_files {
            let mut reader = open_jsonl_reader(path)?;
            let mut batch_lines: Vec<String> = Vec::with_capacity(cfg.parse_batch_lines.max(64));
            let mut batch_bytes = 0usize;
            let mut line_buf = String::new();
            let mut file_line_no = 0usize;

            loop {
                line_buf.clear();
                let n = reader.read_line(&mut line_buf)?;
                if n > 0 {
                    file_line_no += 1;
                    let trimmed = line_buf.trim();
                    if !trimmed.is_empty() {
                        batch_bytes = batch_bytes.saturating_add(n);
                        batch_lines.push(trimmed.to_string());
                    }
                }
                let eof = n == 0;
                if !batch_lines.is_empty()
                    && (eof
                        || batch_lines.len() >= cfg.parse_batch_lines.max(1)
                        || batch_bytes >= cfg.parse_batch_bytes.max(64 * 1024))
                {
                    let lines_to_parse = std::mem::take(&mut batch_lines);
                    let raw_batch_bytes = batch_bytes as u64;
                    batch_bytes = 0;

                    let parsed = parse_span_batch_parallel(
                        &lines_to_parse,
                        &ring,
                        num_shards,
                        cutoff_ts_ns,
                        workers,
                        path,
                        file_line_no,
                    )?;
                    total_raw_bytes = total_raw_bytes.saturating_add(raw_batch_bytes);
                    spans_converted = spans_converted.saturating_add(parsed.kept);
                    spans_dropped_after_cutoff =
                        spans_dropped_after_cutoff.saturating_add(parsed.dropped);
                    for (proj, cnt) in parsed.project_counts {
                        *project_counts.entry(proj).or_insert(0) += cnt;
                    }
                    for (s, acc) in shard_accum.iter_mut().enumerate().take(num_shards) {
                        acc.spans_kept += parsed.per_shard_kept[s];
                        acc.spans_dropped_after_cutoff += parsed.per_shard_dropped[s];
                        acc.raw_bytes += parsed.per_shard_raw_bytes[s];
                        if let Some(mn) = parsed.per_shard_min_ts[s] {
                            acc.record_ts(mn);
                            global_min_ts = Some(global_min_ts.map_or(mn, |g| g.min(mn)));
                        }
                        if let Some(mx) = parsed.per_shard_max_ts[s] {
                            acc.record_ts(mx);
                            global_max_ts = Some(global_max_ts.map_or(mx, |g| g.max(mx)));
                        }
                    }
                    for (s, shard_spans) in parsed.buckets.into_iter().enumerate() {
                        if !shard_spans.is_empty()
                            && let Some(ref tx) = senders[s]
                        {
                            tx.send(ShardMsg::Spans(shard_spans)).map_err(|_| {
                                DbError::Storage(format!(
                                    "shard_{s} writer worker terminated unexpectedly"
                                ))
                            })?;
                        }
                    }
                }
                if eof {
                    break;
                }
            }
        }
        Ok(())
    })();

    if let Err(e) = span_res {
        drop(senders);
        for h in worker_handles {
            let _ = h.join();
        }
        return Err(e);
    }

    // ── Phase 2: Stream & parallel-convert companion ClickHouse tables (.ctseg V2 Zstd)
    //             and native Eval LSM `scores` (.tsst) ───────────────────────────────────────────
    let mut disconnected_shard = None;
    let comp_res: Result<()> = (|| {
        let mut send = |s: usize, msg: ShardMsg| -> Result<()> {
            if let Some(tx) = &senders[s] {
                tx.send(msg).map_err(|_| {
                    disconnected_shard = Some(s);
                    DbError::Storage(format!("shard_{s} writer worker terminated unexpectedly"))
                })?;
            }
            Ok(())
        };
        for comp in &cfg.companion_files {
            if comp.table.trim().eq_ignore_ascii_case("scores") {
                let mut reader = open_jsonl_reader(&comp.path)?;
                let mut batch_lines: Vec<String> =
                    Vec::with_capacity(cfg.parse_batch_lines.max(64));
                let mut batch_bytes = 0usize;
                let mut line_buf = String::new();
                let mut file_line_no = 0usize;

                loop {
                    line_buf.clear();
                    let n = reader.read_line(&mut line_buf)?;
                    if n > 0 {
                        file_line_no += 1;
                        let trimmed = line_buf.trim();
                        if !trimmed.is_empty() {
                            batch_bytes = batch_bytes.saturating_add(n);
                            batch_lines.push(trimmed.to_string());
                        }
                    }
                    let eof = n == 0;
                    if !batch_lines.is_empty()
                        && (eof
                            || batch_lines.len() >= cfg.parse_batch_lines.max(1)
                            || batch_bytes >= cfg.parse_batch_bytes.max(64 * 1024))
                    {
                        let lines_to_parse = std::mem::take(&mut batch_lines);
                        let raw_batch_bytes = batch_bytes as u64;
                        batch_bytes = 0;

                        let parsed = parse_scores_batch_parallel(
                            &lines_to_parse,
                            &ring,
                            num_shards,
                            cutoff_ts_ns,
                            workers,
                            &comp.path,
                            file_line_no,
                        )?;
                        total_raw_bytes = total_raw_bytes.saturating_add(raw_batch_bytes);
                        companion_rows_converted =
                            companion_rows_converted.saturating_add(parsed.kept);
                        companion_rows_dropped_after_cutoff =
                            companion_rows_dropped_after_cutoff.saturating_add(parsed.dropped);

                        let entry = companion_stats_map
                            .entry("scores".to_string())
                            .or_insert_with(|| CompanionTableStats {
                                source_table: "scores".to_string(),
                                target_table: "scores".to_string(),
                                ..CompanionTableStats::default()
                            });
                        entry.rows_kept += parsed.kept;
                        entry.rows_dropped_after_cutoff += parsed.dropped;
                        entry.raw_bytes += raw_batch_bytes;
                        if let Some(mn) = parsed.min_ts_ns {
                            entry.min_ts_ns = Some(entry.min_ts_ns.map_or(mn, |v| v.min(mn)));
                            global_min_ts = Some(global_min_ts.map_or(mn, |g| g.min(mn)));
                        }
                        if let Some(mx) = parsed.max_ts_ns {
                            entry.max_ts_ns = Some(entry.max_ts_ns.map_or(mx, |v| v.max(mx)));
                            global_max_ts = Some(global_max_ts.map_or(mx, |g| g.max(mx)));
                        }
                        for (s, acc) in shard_accum.iter_mut().enumerate().take(num_shards) {
                            if parsed.per_shard_kept[s] > 0 {
                                *acc.companion_rows_kept
                                    .entry("scores".to_string())
                                    .or_insert(0) += parsed.per_shard_kept[s];
                            }
                            acc.raw_bytes += parsed.per_shard_raw_bytes[s];
                            if let Some(mn) = parsed.per_shard_min_ts[s] {
                                acc.record_ts(mn);
                            }
                            if let Some(mx) = parsed.per_shard_max_ts[s] {
                                acc.record_ts(mx);
                            }
                        }
                        for (s, shard_scores) in parsed.buckets.into_iter().enumerate() {
                            if !shard_scores.is_empty() {
                                send(s, ShardMsg::Scores(shard_scores))?;
                            }
                        }
                    }
                    if eof {
                        break;
                    }
                }
                continue;
            }

            let mut reader = open_jsonl_reader(&comp.path)?;
            let mut schema_created = false;
            let mut target_table_name: Option<String> = None;
            let mut batch_lines: Vec<String> = Vec::with_capacity(cfg.parse_batch_lines.max(64));
            let mut batch_bytes = 0usize;
            let mut line_buf = String::new();
            let mut file_line_no = 0usize;

            loop {
                line_buf.clear();
                let n = reader.read_line(&mut line_buf)?;
                if n > 0 {
                    file_line_no += 1;
                    let trimmed = line_buf.trim();
                    if !trimmed.is_empty() {
                        batch_bytes = batch_bytes.saturating_add(n);
                        batch_lines.push(trimmed.to_string());
                    }
                }
                let eof = n == 0;
                if !batch_lines.is_empty()
                    && (eof
                        || batch_lines.len() >= cfg.parse_batch_lines.max(1)
                        || batch_bytes >= cfg.parse_batch_bytes.max(64 * 1024))
                {
                    let lines_to_parse = std::mem::take(&mut batch_lines);
                    let raw_batch_bytes = batch_bytes as u64;
                    batch_bytes = 0;

                    let parsed = parse_companion_batch_parallel(
                        &lines_to_parse,
                        &comp.table,
                        &ring,
                        num_shards,
                        cutoff_ts_ns,
                        workers,
                        &comp.path,
                        file_line_no,
                    )?;

                    if !schema_created {
                        let sample = parsed
                            .buckets
                            .iter()
                            .find_map(|b| b.first());
                        let schema = companion_table_schema(&comp.table, sample)?;
                        target_table_name = Some(schema.name.clone());
                        for s in 0..num_shards {
                            send(s, ShardMsg::EnsureCompanionTable(Box::new(schema.clone())))?;
                        }
                        schema_created = true;
                    }

                    let tgt = target_table_name.as_deref().unwrap_or(&comp.table);
                    total_raw_bytes = total_raw_bytes.saturating_add(raw_batch_bytes);
                    companion_rows_converted = companion_rows_converted.saturating_add(parsed.kept);
                    companion_rows_dropped_after_cutoff =
                        companion_rows_dropped_after_cutoff.saturating_add(parsed.dropped);

                    let entry = companion_stats_map
                        .entry(comp.table.clone())
                        .or_insert_with(|| CompanionTableStats {
                            source_table: comp.table.clone(),
                            target_table: tgt.to_string(),
                            ..CompanionTableStats::default()
                        });
                    entry.rows_kept += parsed.kept;
                    entry.rows_dropped_after_cutoff += parsed.dropped;
                    entry.raw_bytes += raw_batch_bytes;
                    if let Some(mn) = parsed.min_ts_ns {
                        entry.min_ts_ns = Some(entry.min_ts_ns.map_or(mn, |v| v.min(mn)));
                        global_min_ts = Some(global_min_ts.map_or(mn, |g| g.min(mn)));
                    }
                    if let Some(mx) = parsed.max_ts_ns {
                        entry.max_ts_ns = Some(entry.max_ts_ns.map_or(mx, |v| v.max(mx)));
                        global_max_ts = Some(global_max_ts.map_or(mx, |g| g.max(mx)));
                    }

                    for (s, acc) in shard_accum.iter_mut().enumerate().take(num_shards) {
                        if parsed.per_shard_kept[s] > 0 {
                            *acc.companion_rows_kept
                                .entry(tgt.to_string())
                                .or_insert(0) += parsed.per_shard_kept[s];
                        }
                        acc.raw_bytes += parsed.per_shard_raw_bytes[s];
                        if let Some(mn) = parsed.per_shard_min_ts[s] {
                            acc.record_ts(mn);
                        }
                        if let Some(mx) = parsed.per_shard_max_ts[s] {
                            acc.record_ts(mx);
                        }
                    }

                    for (s, shard_rows) in parsed.buckets.into_iter().enumerate() {
                        if !shard_rows.is_empty() {
                            send(
                                s,
                                ShardMsg::CompanionRows {
                                    table: tgt.to_string(),
                                    rows: shard_rows,
                                },
                            )?;
                        }
                    }
                }
                if eof {
                    break;
                }
            }

            // Even if a companion file was empty, ensure the known schema exists across all shards.
            if !schema_created && let Ok(schema) = companion_table_schema(&comp.table, None) {
                let tgt = schema.name.clone();
                for s in 0..num_shards {
                    send(s, ShardMsg::EnsureCompanionTable(Box::new(schema.clone())))?;
                }
                companion_stats_map
                    .entry(comp.table.clone())
                    .or_insert_with(|| CompanionTableStats {
                        source_table: comp.table.clone(),
                        target_table: tgt,
                        ..CompanionTableStats::default()
                    });
            }
        }
        Ok(())
    })();

    // Close all channels so every shard worker flushes, verifies integrity, and exits.
    for tx_opt in &mut senders {
        tx_opt.take();
    }
    drop(senders);

    let mut worker_results: Vec<Option<ShardWorkerResult>> =
        (0..num_shards).map(|_| None).collect();
    let mut failure = comp_res.err();
    for (s, handle) in worker_handles.into_iter().enumerate() {
        let err = match handle.join() {
            Ok(Ok(res)) => {
                let sid = res.shard_id;
                worker_results[sid] = Some(res);
                continue;
            }
            Ok(Err(e)) => e,
            Err(_) => DbError::Storage("bulk_convert shard worker panicked".into()),
        };
        // A later send can only report a closed channel. Use that writer's
        // actual error, but don't mask independent input or parsing failures.
        if failure.is_none() || disconnected_shard == Some(s) {
            failure = Some(err);
        }
    }
    if let Some(e) = failure {
        return Err(e);
    }

    let worker_results: Vec<ShardWorkerResult> = worker_results.into_iter().flatten().collect();

    // ── Phase 3: Optional parallel publish to GCS / ObjectStore (`{prefix}/shard_<i>/`) ─────────
    let mut published_meta: Vec<(Option<String>, Option<u64>, usize)> =
        vec![(None, None, 0); num_shards];
    type ShardPublishOutcome = (usize, String, Option<u64>, usize);
    if let Some((ref store, ref base_prefix)) = cfg.object_store {
        let clean_base = base_prefix.trim().trim_matches('/');
        let kr_ref = cfg.key_ring.as_ref();
        // Publish 1 shard at a time (each shard uploads its `.tseg`/`.tidx`/`.tsst`/`.ctseg` files
        // 8-way in parallel to GCS) so multi-shard Merkle `.tpak` packing never multiplies peak RAM!
        let mut publish_res: Vec<Result<ShardPublishOutcome>> =
            Vec::with_capacity(worker_results.len());
        for wr in &worker_results {
            let shard_id = wr.shard_id;
            let shard_dir = wr.shard_dir.clone();
            let shard_prefix = if clean_base.is_empty() {
                format!("shard_{shard_id}")
            } else {
                format!("{clean_base}/shard_{shard_id}")
            };
            let store_c = Arc::clone(store);
            publish_res.push(
                publish_shard_to_object_store(shard_id, &shard_dir, store_c, &shard_prefix, kr_ref)
                    .map(|(epoch, objs)| (shard_id, shard_prefix, epoch, objs)),
            );
        }
        for item in publish_res {
            let (sid, pfx, ep, objs) = item?;
            published_meta[sid] = (Some(pfx), ep, objs);
        }
    }

    // ── Phase 4: Build structured report & persist `cutoff_manifest.json` ───────────────────────
    let mut total_compressed_bytes = 0u64;
    let mut total_storage_breakdown = StorageBreakdown::default();
    let mut per_shard_counts = Vec::with_capacity(num_shards);
    let mut shards = Vec::with_capacity(num_shards);

    for wr in &worker_results {
        let sid = wr.shard_id;
        let acc = &shard_accum[sid];
        total_compressed_bytes = total_compressed_bytes.saturating_add(wr.compressed_bytes);
        total_storage_breakdown.add(&wr.storage_breakdown);
        per_shard_counts.push(acc.spans_kept);
        let (obj_prefix, manifest_epoch, published_objects) = published_meta[sid].clone();
        let local_dir_str = if cfg.out_dir.is_some() {
            Some(wr.shard_dir.to_string_lossy().to_string())
        } else {
            None
        };
        shards.push(ShardWatermark {
            shard_id: sid,
            local_dir: local_dir_str,
            object_store_prefix: obj_prefix,
            spans_kept: acc.spans_kept,
            spans_dropped_after_cutoff: acc.spans_dropped_after_cutoff,
            unique_traces: wr.unique_traces,
            companion_rows_kept: acc.companion_rows_kept.clone(),
            raw_bytes: acc.raw_bytes,
            compressed_bytes: wr.compressed_bytes,
            min_ts_ns: acc.min_ts_ns,
            max_ts_ns: acc.max_ts_ns,
            cdc_catchup_watermark_ns: cutoff_ts_ns.or(acc.max_ts_ns),
            columnar_segments: wr.columnar_segments,
            manifest_epoch,
            published_objects,
            integrity_ok: wr.integrity_ok,
            storage_breakdown: wr.storage_breakdown,
        });
    }

    let mut proj_vec: Vec<(String, u64)> = project_counts.into_iter().collect();
    proj_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    proj_vec.truncate(10);
    let denom = spans_converted.max(1) as f64;
    let per_project_top10: Vec<ProjectSpanCount> = proj_vec
        .into_iter()
        .map(|(project_id, spans)| ProjectSpanCount {
            project_id,
            spans,
            share_pct: (spans as f64) * 100.0 / denom,
        })
        .collect();

    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);
    let ratio = if total_compressed_bytes > 0 {
        (total_raw_bytes as f64) / (total_compressed_bytes as f64)
    } else {
        0.0
    };
    let spans_per_sec = (spans_converted as f64) / elapsed_secs;

    let mut report = BulkConvertReport {
        num_shards,
        spans_converted,
        spans_dropped_after_cutoff,
        companion_rows_converted,
        companion_rows_dropped_after_cutoff,
        raw_bytes: total_raw_bytes,
        compressed_bytes: total_compressed_bytes,
        ratio,
        elapsed_secs,
        spans_per_sec,
        min_ts_ns: global_min_ts,
        max_ts_ns: global_max_ts,
        cutoff_ts: cfg.cutoff_ts.clone(),
        cutoff_ts_ns,
        per_shard_counts,
        per_project_top10,
        companion_tables: companion_stats_map,
        shards,
        cutoff_manifest_path: None,
        cutoff_manifest_object_key: None,
        storage_breakdown: total_storage_breakdown,
    };

    let manifest_bytes = format!("{}\n", report.cutoff_manifest_json().to_canonical_string())
        .into_bytes();

    if let Some(ref out_dir) = cfg.out_dir {
        let manifest_path = out_dir.join("cutoff_manifest.json");
        let tmp_path = out_dir.join(format!("cutoff_manifest.json.tmp.{}", now_unix_nanos()));
        fs::write(&tmp_path, &manifest_bytes)?;
        fs::rename(&tmp_path, &manifest_path)?;
        report.cutoff_manifest_path = Some(manifest_path);
    }

    if let Some((ref store, ref base_prefix)) = cfg.object_store {
        let clean_base = base_prefix.trim().trim_matches('/');
        let key = if clean_base.is_empty() {
            "cutoff_manifest.json".to_string()
        } else {
            format!("{clean_base}/cutoff_manifest.json")
        };
        store.put(&key, &manifest_bytes)?;
        report.cutoff_manifest_object_key = Some(key);
    }

    Ok(report)
}

/// Publish an already-converted local shard root (`<out_dir>/shard_0..shard_{num_shards-1}` +
/// optional `<out_dir>/cutoff_manifest.json`) directly to an [`ObjectStore`] (`gs://` / `s3://`)
/// in parallel across all shards, without re-converting raw JSONL inputs.
pub fn publish_existing_shards(
    out_dir: &Path,
    num_shards: usize,
    store: Arc<dyn ObjectStore>,
    base_prefix: &str,
    key_ring: Option<&KeyRing>,
) -> Result<JsonValue> {
    if num_shards == 0 {
        return Err(DbError::InvalidArgument(
            "num_shards must be >= 1".into(),
        ));
    }
    let started = Instant::now();
    let clean_base = base_prefix.trim().trim_matches('/');
    let mut shard_dirs = Vec::with_capacity(num_shards);
    for sid in 0..num_shards {
        let sd = out_dir.join(format!("shard_{sid}"));
        if !sd.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "expected converted shard directory '{}' for --publish-only",
                sd.display()
            )));
        }
        shard_dirs.push((sid, sd));
    }

    type ExistingPublishRes = (usize, String, Option<u64>, usize);
    // Publish 1 shard at a time (each shard uploads files 8-way in parallel) to keep peak RAM bounded.
    let mut results: Vec<Result<ExistingPublishRes>> = Vec::with_capacity(shard_dirs.len());
    for (sid, sd) in &shard_dirs {
        let shard_id = *sid;
        let shard_dir = sd.clone();
        let shard_prefix = if clean_base.is_empty() {
            format!("shard_{shard_id}")
        } else {
            format!("{clean_base}/shard_{shard_id}")
        };
        let store_c = Arc::clone(&store);
        results.push(
            publish_shard_to_object_store(shard_id, &shard_dir, store_c, &shard_prefix, key_ring)
                .map(|(epoch, objs)| (shard_id, shard_prefix, epoch, objs)),
        );
    }

    let mut per_shard = Vec::with_capacity(num_shards);
    let mut total_objects = 0usize;
    for r in results {
        let (sid, pfx, ep, objs) = r?;
        total_objects += objs;
        let mut sm = BTreeMap::new();
        sm.insert("shard_id".into(), JsonValue::Int(sid as i64));
        sm.insert("object_store_prefix".into(), JsonValue::String(pfx));
        sm.insert(
            "manifest_epoch".into(),
            ep.map(|e| JsonValue::Int(e as i64))
                .unwrap_or(JsonValue::Null),
        );
        sm.insert("published_objects".into(), JsonValue::Int(objs as i64));
        per_shard.push(JsonValue::Object(sm));
    }

    let mut cutoff_manifest_key: Option<String> = None;
    let local_manifest = out_dir.join("cutoff_manifest.json");
    if local_manifest.is_file() {
        let bytes = fs::read(&local_manifest)?;
        let key = if clean_base.is_empty() {
            "cutoff_manifest.json".to_string()
        } else {
            format!("{clean_base}/cutoff_manifest.json")
        };
        store.put(&key, &bytes)?;
        total_objects += 1;
        cutoff_manifest_key = Some(key);
    }

    let elapsed_secs = started.elapsed().as_secs_f64();
    let mut out = BTreeMap::new();
    out.insert("mode".into(), JsonValue::String("publish_only".into()));
    out.insert("num_shards".into(), JsonValue::Int(num_shards as i64));
    out.insert(
        "total_objects_uploaded".into(),
        JsonValue::Int(total_objects as i64),
    );
    out.insert(
        "elapsed_secs".into(),
        JsonValue::Float(round3(elapsed_secs)),
    );
    if let Some(k) = cutoff_manifest_key {
        out.insert("cutoff_manifest_object_key".into(), JsonValue::String(k));
    }
    out.insert("shards".into(), JsonValue::Array(per_shard));
    Ok(JsonValue::Object(out))
}

/// Publish one converted local shard directory (`chunks/`, `segments/`, `eval_lsm/`, `custom_tables/`)
/// to `ObjectStore` under `shard_prefix` using parallel uploads + atomic CAS manifest (`ifGenerationMatch=0`).
/// Preserves all local shard files intact so `--out-dir` remains directly queryable!
fn publish_shard_to_object_store(
    shard_id: usize,
    shard_dir: &Path,
    store: Arc<dyn ObjectStore>,
    shard_prefix: &str,
    key_ring: Option<&KeyRing>,
) -> Result<(Option<u64>, usize)> {
    let mut uploaded_objects = 0usize;

    // 1. Publish batched 64 MiB Merkle `.tpak` + `.tidx` packfiles FIRST so remote readers never
    //    observe a `.tseg` pointing to an absent Merkle chunk.
    let chunks_dir = shard_dir.join("chunks");
    if chunks_dir.exists() {
        // Reset any persisted remote watermark before opening because each bulk publish may
        // target a different bucket or recover from an incomplete upload under the same prefix.
        MerkleDagStore::reset_persisted_remote_watermark(&chunks_dir);
        let mut merkle = MerkleDagStore::open_with_keyring(&chunks_dir, key_ring.cloned())?;
        merkle.attach_remote_store(Arc::clone(&store), shard_prefix);
        let packs = merkle.publish_remote_packs()?;
        uploaded_objects += packs.saturating_mul(2);
    }

    // 2. Parallel-upload Eval LSM `.tsst` files (up to 8 workers per shard).
    let mut eval_ssts: Vec<ManifestEvalSstEntry> = Vec::new();
    let lsm_dir = shard_dir.join("eval_lsm");
    if lsm_dir.exists() {
        let mut tsst_files: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&lsm_dir)? {
            let p = entry?.path();
            if p.is_file()
                && let Some(fname) = p.file_name().and_then(|s| s.to_str())
                && fname.ends_with(".tsst")
            {
                tsst_files.push((fname.to_string(), p));
            }
        }
        if !tsst_files.is_empty() {
            let upload_workers = tsst_files.len().min(8);
            let chunk_size = tsst_files.len().div_ceil(upload_workers);
            let store_ref = &store;
            let parts: Vec<Result<Vec<ManifestEvalSstEntry>>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(upload_workers);
                for chunk in tsst_files.chunks(chunk_size) {
                    handles.push(scope.spawn(move || -> Result<Vec<ManifestEvalSstEntry>> {
                        let mut local = Vec::with_capacity(chunk.len());
                        for (fname, path) in chunk {
                            let bytes = fs::read(path)?;
                            let obj_key = format!("{shard_prefix}/eval_lsm/{fname}");
                            store_ref.put(&obj_key, &bytes)?;
                            let (level, sst_id) = parse_tsst_level_and_id(fname);
                            local.push(ManifestEvalSstEntry {
                                sst_id,
                                level,
                                filename: fname.clone(),
                                object_key: obj_key,
                                file_size_bytes: bytes.len() as u64,
                            });
                        }
                        Ok(local)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().map_err(|_| {
                            DbError::Storage("eval_lsm parallel upload worker panicked".into())
                        })?
                    })
                    .collect()
            });
            for p in parts {
                let entries = p?;
                uploaded_objects += entries.len();
                eval_ssts.extend(entries);
            }
        }
    }

    // 3. Upload `.tseg` + `.tidx` in parallel & commit atomic CAS manifest (`ManifestCatalog`).
    //    Notice `writer_id` includes `"worker"` so any stateless pod or shard node mounts cleanly!
    let mut manifest_epoch: Option<u64> = None;
    let segs_dir = shard_dir.join("segments");
    if segs_dir.exists() {
        let mut columnar = ColumnarStore::open_with_keyring(&segs_dir, key_ring.cloned())?;
        let plan = columnar.prepare_offlock_publish(Arc::clone(&store), shard_prefix)?;
        let writer_id = format!("bulk-convert-worker-shard-{shard_id}");
        let uploaded = plan.upload_and_commit_cas(&writer_id, &eval_ssts)?;
        if uploaded.epoch > 0 {
            manifest_epoch = Some(uploaded.epoch);
            uploaded_objects += columnar.segments.len().saturating_mul(2) + 2;
        }
        // Intentionally do NOT call `columnar.commit_offlock_publish(...)` so local `--out-dir`
        // `.tseg`/`.tidx` files remain intact for direct local serving!
    }

    // 4. Parallel-upload companion `custom_tables/` `.ctseg` V2 Zstd segments & metadata.
    let ct_dir = shard_dir.join("custom_tables");
    if ct_dir.exists() {
        let mut ct_files: Vec<(String, PathBuf)> = Vec::new();
        collect_files_recursive(&ct_dir, &ct_dir, shard_prefix, "custom_tables", &mut ct_files)?;
        if !ct_files.is_empty() {
            let upload_workers = ct_files.len().min(8);
            let chunk_size = ct_files.len().div_ceil(upload_workers);
            let store_ref = &store;
            let res: Vec<Result<usize>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(upload_workers);
                for chunk in ct_files.chunks(chunk_size) {
                    handles.push(scope.spawn(move || -> Result<usize> {
                        let mut count = 0usize;
                        for (key, path) in chunk {
                            let bytes = fs::read(path)?;
                            store_ref.put(key, &bytes)?;
                            count += 1;
                        }
                        Ok(count)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().map_err(|_| {
                            DbError::Storage("custom_tables parallel upload worker panicked".into())
                        })?
                    })
                    .collect()
            });
            for r in res {
                uploaded_objects += r?;
            }
        }
    }

    Ok((manifest_epoch, uploaded_objects))
}

fn parse_tsst_level_and_id(fname: &str) -> (u8, u64) {
    // Canonical `eval_lsm` format: `L{level}_{id:08}.tsst` (e.g. `L1_00000002.tsst`),
    // plus legacy fallbacks `sst_L{level}_{id}.tsst` and `sst_{id}.tsst`.
    let stem = fname.strip_suffix(".tsst").unwrap_or(fname);
    if let Some(rest) = stem.strip_prefix('L')
        && let Some((l, id)) = rest.split_once('_')
        && let (Ok(lvl), Ok(sid)) = (l.parse::<u8>(), id.parse::<u64>())
    {
        return (lvl, sid);
    }
    if let Some(rest) = stem.strip_prefix("sst_L")
        && let Some((l, id)) = rest.split_once('_')
    {
        return (l.parse().unwrap_or(0), id.parse().unwrap_or(1));
    }
    if let Some(rest) = stem.strip_prefix("sst_") {
        return (0, rest.parse().unwrap_or(1));
    }
    (0, 1)
}

fn collect_files_recursive(
    base_dir: &Path,
    cur_dir: &Path,
    shard_prefix: &str,
    sub_name: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(cur_dir)? {
        let p = entry?.path();
        if p.is_dir() {
            collect_files_recursive(base_dir, &p, shard_prefix, sub_name, out)?;
        } else if p.is_file()
            && let Some(fname) = p.file_name().and_then(|s| s.to_str())
            && !fname.contains(".tmp")
            && let Ok(rel) = p.strip_prefix(base_dir)
        {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            out.push((format!("{shard_prefix}/{sub_name}/{rel_s}"), p));
        }
    }
    Ok(())
}

struct ParsedSpanBatch {
    buckets: Vec<Vec<Span>>,
    kept: u64,
    dropped: u64,
    per_shard_kept: Vec<u64>,
    per_shard_dropped: Vec<u64>,
    per_shard_raw_bytes: Vec<u64>,
    per_shard_min_ts: Vec<Option<u64>>,
    per_shard_max_ts: Vec<Option<u64>>,
    project_counts: HashMap<String, u64>,
}

fn parse_span_batch_parallel(
    lines: &[String],
    ring: &ConsistentHashRing,
    num_shards: usize,
    cutoff_ts_ns: Option<u64>,
    workers: usize,
    source_path: &Path,
    end_line_no: usize,
) -> Result<ParsedSpanBatch> {
    let eff_workers = workers.min(lines.len().div_ceil(64)).max(1);
    let chunk_size = lines.len().div_ceil(eff_workers);
    let base_line_no = end_line_no.saturating_sub(lines.len());

    let parts: Vec<Result<ParsedSpanBatch>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(eff_workers);
        for (cidx, chunk) in lines.chunks(chunk_size).enumerate() {
            let chunk_start_line = base_line_no + cidx * chunk_size;
            handles.push(scope.spawn(move || -> Result<ParsedSpanBatch> {
                let mut buckets: Vec<Vec<Span>> = (0..num_shards).map(|_| Vec::new()).collect();
                let mut per_shard_kept = vec![0u64; num_shards];
                let mut per_shard_dropped = vec![0u64; num_shards];
                let mut per_shard_raw_bytes = vec![0u64; num_shards];
                let mut per_shard_min_ts: Vec<Option<u64>> = vec![None; num_shards];
                let mut per_shard_max_ts: Vec<Option<u64>> = vec![None; num_shards];
                let mut project_counts: HashMap<String, u64> = HashMap::new();
                let mut kept = 0u64;
                let mut dropped = 0u64;

                for (i, line) in chunk.iter().enumerate() {
                    let mut val = json::parse(line).map_err(|e| {
                        DbError::InvalidArgument(format!(
                            "JSONEachRow parse error in '{}' near line {}: {e}",
                            source_path.display(),
                            chunk_start_line + i + 1
                        ))
                    })?;
                    let span = Span::from_json_owned_fast(&mut val, false).map_err(|e| {
                        DbError::InvalidArgument(format!(
                            "span decode error in '{}' near line {}: {e}",
                            source_path.display(),
                            chunk_start_line + i + 1
                        ))
                    })?;
                    let project_id = extract_span_project_id(&span);
                    let trace_key = span.trace_id.to_hex();
                    let shard_id = route_with_ring(ring, &project_id, &trace_key);

                    if let Some(cutoff) = cutoff_ts_ns
                        && span.start_ns > cutoff
                    {
                        dropped += 1;
                        per_shard_dropped[shard_id] += 1;
                        continue;
                    }

                    kept += 1;
                    per_shard_kept[shard_id] += 1;
                    per_shard_raw_bytes[shard_id] += (line.len() + 1) as u64;
                    if span.start_ns > 0 {
                        let ts = span.start_ns;
                        per_shard_min_ts[shard_id] =
                            Some(per_shard_min_ts[shard_id].map_or(ts, |m| m.min(ts)));
                        per_shard_max_ts[shard_id] =
                            Some(per_shard_max_ts[shard_id].map_or(ts, |m| m.max(ts)));
                    }
                    let proj_label = if project_id.is_empty() {
                        "(unscoped)".to_string()
                    } else {
                        project_id
                    };
                    *project_counts.entry(proj_label).or_insert(0) += 1;
                    buckets[shard_id].push(span);
                }

                Ok(ParsedSpanBatch {
                    buckets,
                    kept,
                    dropped,
                    per_shard_kept,
                    per_shard_dropped,
                    per_shard_raw_bytes,
                    per_shard_min_ts,
                    per_shard_max_ts,
                    project_counts,
                })
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().map_err(|_| {
                    DbError::Storage("parallel span JSONEachRow parser panicked".into())
                })?
            })
            .collect()
    });

    let mut merged = ParsedSpanBatch {
        buckets: (0..num_shards).map(|_| Vec::new()).collect(),
        kept: 0,
        dropped: 0,
        per_shard_kept: vec![0u64; num_shards],
        per_shard_dropped: vec![0u64; num_shards],
        per_shard_raw_bytes: vec![0u64; num_shards],
        per_shard_min_ts: vec![None; num_shards],
        per_shard_max_ts: vec![None; num_shards],
        project_counts: HashMap::new(),
    };
    for part in parts {
        let p = part?;
        merged.kept += p.kept;
        merged.dropped += p.dropped;
        for (k, v) in p.project_counts {
            *merged.project_counts.entry(k).or_insert(0) += v;
        }
        for s in 0..num_shards {
            merged.per_shard_kept[s] += p.per_shard_kept[s];
            merged.per_shard_dropped[s] += p.per_shard_dropped[s];
            merged.per_shard_raw_bytes[s] += p.per_shard_raw_bytes[s];
            if let Some(mn) = p.per_shard_min_ts[s] {
                merged.per_shard_min_ts[s] =
                    Some(merged.per_shard_min_ts[s].map_or(mn, |m| m.min(mn)));
            }
            if let Some(mx) = p.per_shard_max_ts[s] {
                merged.per_shard_max_ts[s] =
                    Some(merged.per_shard_max_ts[s].map_or(mx, |m| m.max(mx)));
            }
        }
        for (s, mut b) in p.buckets.into_iter().enumerate() {
            merged.buckets[s].append(&mut b);
        }
    }
    Ok(merged)
}

struct ParsedScoresBatch {
    buckets: Vec<Vec<EvalScore>>,
    kept: u64,
    dropped: u64,
    per_shard_kept: Vec<u64>,
    per_shard_raw_bytes: Vec<u64>,
    per_shard_min_ts: Vec<Option<u64>>,
    per_shard_max_ts: Vec<Option<u64>>,
    min_ts_ns: Option<u64>,
    max_ts_ns: Option<u64>,
}

fn parse_scores_batch_parallel(
    lines: &[String],
    ring: &ConsistentHashRing,
    num_shards: usize,
    cutoff_ts_ns: Option<u64>,
    workers: usize,
    source_path: &Path,
    end_line_no: usize,
) -> Result<ParsedScoresBatch> {
    let eff_workers = workers.min(lines.len().div_ceil(64)).max(1);
    let chunk_size = lines.len().div_ceil(eff_workers);
    let base_line_no = end_line_no.saturating_sub(lines.len());

    let parts: Vec<Result<ParsedScoresBatch>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(eff_workers);
        for (cidx, chunk) in lines.chunks(chunk_size).enumerate() {
            let chunk_start_line = base_line_no + cidx * chunk_size;
            handles.push(scope.spawn(move || -> Result<ParsedScoresBatch> {
                let mut buckets: Vec<Vec<EvalScore>> =
                    (0..num_shards).map(|_| Vec::new()).collect();
                let mut per_shard_kept = vec![0u64; num_shards];
                let mut per_shard_raw_bytes = vec![0u64; num_shards];
                let mut per_shard_min_ts: Vec<Option<u64>> = vec![None; num_shards];
                let mut per_shard_max_ts: Vec<Option<u64>> = vec![None; num_shards];
                let mut min_ts_ns: Option<u64> = None;
                let mut max_ts_ns: Option<u64> = None;
                let mut kept = 0u64;
                let mut dropped = 0u64;

                for (i, line) in chunk.iter().enumerate() {
                    let val = json::parse(line).map_err(|e| {
                        DbError::InvalidArgument(format!(
                            "scores JSONEachRow parse error in '{}' near line {}: {e}",
                            source_path.display(),
                            chunk_start_line + i + 1
                        ))
                    })?;
                    let score = EvalScore::from_json(&val).map_err(|e| {
                        DbError::InvalidArgument(format!(
                            "score decode error in '{}' near line {}: {e}",
                            source_path.display(),
                            chunk_start_line + i + 1
                        ))
                    })?;
                    let row_ts = val
                        .get("created_at")
                        .or_else(|| val.get("created_ns"))
                        .and_then(parse_timestamp_to_ns)
                        .or(Some(score.created_ns));
                    if let (Some(cutoff), Some(ts)) = (cutoff_ts_ns, row_ts)
                        && ts > cutoff
                    {
                        dropped += 1;
                        continue;
                    }
                    let proj = val
                        .get("project_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let tid_hex = score.trace_id.to_hex();
                    let shard_id = route_with_ring(ring, proj, &tid_hex);

                    kept += 1;
                    per_shard_kept[shard_id] += 1;
                    per_shard_raw_bytes[shard_id] += (line.len() + 1) as u64;
                    if let Some(ts) = row_ts
                        && ts > 0
                    {
                        min_ts_ns = Some(min_ts_ns.map_or(ts, |m| m.min(ts)));
                        max_ts_ns = Some(max_ts_ns.map_or(ts, |m| m.max(ts)));
                        per_shard_min_ts[shard_id] =
                            Some(per_shard_min_ts[shard_id].map_or(ts, |m| m.min(ts)));
                        per_shard_max_ts[shard_id] =
                            Some(per_shard_max_ts[shard_id].map_or(ts, |m| m.max(ts)));
                    }
                    buckets[shard_id].push(score);
                }
                Ok(ParsedScoresBatch {
                    buckets,
                    kept,
                    dropped,
                    per_shard_kept,
                    per_shard_raw_bytes,
                    per_shard_min_ts,
                    per_shard_max_ts,
                    min_ts_ns,
                    max_ts_ns,
                })
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| DbError::Storage("parallel scores parser panicked".into()))?
            })
            .collect()
    });

    let mut merged = ParsedScoresBatch {
        buckets: (0..num_shards).map(|_| Vec::new()).collect(),
        kept: 0,
        dropped: 0,
        per_shard_kept: vec![0u64; num_shards],
        per_shard_raw_bytes: vec![0u64; num_shards],
        per_shard_min_ts: vec![None; num_shards],
        per_shard_max_ts: vec![None; num_shards],
        min_ts_ns: None,
        max_ts_ns: None,
    };
    for part in parts {
        let p = part?;
        merged.kept += p.kept;
        merged.dropped += p.dropped;
        if let Some(mn) = p.min_ts_ns {
            merged.min_ts_ns = Some(merged.min_ts_ns.map_or(mn, |m| m.min(mn)));
        }
        if let Some(mx) = p.max_ts_ns {
            merged.max_ts_ns = Some(merged.max_ts_ns.map_or(mx, |m| m.max(mx)));
        }
        for s in 0..num_shards {
            merged.per_shard_kept[s] += p.per_shard_kept[s];
            merged.per_shard_raw_bytes[s] += p.per_shard_raw_bytes[s];
            if let Some(mn) = p.per_shard_min_ts[s] {
                merged.per_shard_min_ts[s] =
                    Some(merged.per_shard_min_ts[s].map_or(mn, |m| m.min(mn)));
            }
            if let Some(mx) = p.per_shard_max_ts[s] {
                merged.per_shard_max_ts[s] =
                    Some(merged.per_shard_max_ts[s].map_or(mx, |m| m.max(mx)));
            }
        }
        for (s, mut b) in p.buckets.into_iter().enumerate() {
            merged.buckets[s].append(&mut b);
        }
    }
    Ok(merged)
}

struct ParsedCompanionBatch {
    buckets: Vec<Vec<CustomRow>>,
    kept: u64,
    dropped: u64,
    per_shard_kept: Vec<u64>,
    per_shard_raw_bytes: Vec<u64>,
    per_shard_min_ts: Vec<Option<u64>>,
    per_shard_max_ts: Vec<Option<u64>>,
    min_ts_ns: Option<u64>,
    max_ts_ns: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
fn parse_companion_batch_parallel(
    lines: &[String],
    table: &str,
    ring: &ConsistentHashRing,
    num_shards: usize,
    cutoff_ts_ns: Option<u64>,
    workers: usize,
    source_path: &Path,
    end_line_no: usize,
) -> Result<ParsedCompanionBatch> {
    let eff_workers = workers.min(lines.len().div_ceil(64)).max(1);
    let chunk_size = lines.len().div_ceil(eff_workers);
    let base_line_no = end_line_no.saturating_sub(lines.len());
    let table_low = table.trim().to_ascii_lowercase();

    let parts: Vec<Result<ParsedCompanionBatch>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(eff_workers);
        for (cidx, chunk) in lines.chunks(chunk_size).enumerate() {
            let chunk_start_line = base_line_no + cidx * chunk_size;
            let tbl_ref = &table_low;
            handles.push(scope.spawn(move || -> Result<ParsedCompanionBatch> {
                let mut buckets: Vec<Vec<CustomRow>> =
                    (0..num_shards).map(|_| Vec::new()).collect();
                let mut per_shard_kept = vec![0u64; num_shards];
                let mut per_shard_raw_bytes = vec![0u64; num_shards];
                let mut per_shard_min_ts: Vec<Option<u64>> = vec![None; num_shards];
                let mut per_shard_max_ts: Vec<Option<u64>> = vec![None; num_shards];
                let mut min_ts_ns: Option<u64> = None;
                let mut max_ts_ns: Option<u64> = None;
                let mut kept = 0u64;
                let mut dropped = 0u64;

                for (i, line) in chunk.iter().enumerate() {
                    let val = json::parse(line).map_err(|e| {
                        DbError::InvalidArgument(format!(
                            "companion '{}' JSONEachRow parse error in '{}' near line {}: {e}",
                            tbl_ref,
                            source_path.display(),
                            chunk_start_line + i + 1
                        ))
                    })?;
                    let JsonValue::Object(row) = val else {
                        return Err(DbError::InvalidArgument(format!(
                            "companion '{}' line {} must be a JSON object",
                            tbl_ref,
                            chunk_start_line + i + 1
                        )));
                    };
                    let row_ts = extract_companion_ts_ns(&row);
                    if let (Some(cutoff), Some(ts)) = (cutoff_ts_ns, row_ts)
                        && ts > cutoff
                    {
                        dropped += 1;
                        continue;
                    }
                    let (proj_key, entity_key) = extract_companion_routing_keys(tbl_ref, &row);
                    let shard_id = route_with_ring(ring, &proj_key, &entity_key);

                    kept += 1;
                    per_shard_kept[shard_id] += 1;
                    per_shard_raw_bytes[shard_id] += (line.len() + 1) as u64;
                    if let Some(ts) = row_ts
                        && ts > 0
                    {
                        min_ts_ns = Some(min_ts_ns.map_or(ts, |m| m.min(ts)));
                        max_ts_ns = Some(max_ts_ns.map_or(ts, |m| m.max(ts)));
                        per_shard_min_ts[shard_id] =
                            Some(per_shard_min_ts[shard_id].map_or(ts, |m| m.min(ts)));
                        per_shard_max_ts[shard_id] =
                            Some(per_shard_max_ts[shard_id].map_or(ts, |m| m.max(ts)));
                    }
                    buckets[shard_id].push(row);
                }

                Ok(ParsedCompanionBatch {
                    buckets,
                    kept,
                    dropped,
                    per_shard_kept,
                    per_shard_raw_bytes,
                    per_shard_min_ts,
                    per_shard_max_ts,
                    min_ts_ns,
                    max_ts_ns,
                })
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().map_err(|_| {
                    DbError::Storage("parallel companion JSONEachRow parser panicked".into())
                })?
            })
            .collect()
    });

    let mut merged = ParsedCompanionBatch {
        buckets: (0..num_shards).map(|_| Vec::new()).collect(),
        kept: 0,
        dropped: 0,
        per_shard_kept: vec![0u64; num_shards],
        per_shard_raw_bytes: vec![0u64; num_shards],
        per_shard_min_ts: vec![None; num_shards],
        per_shard_max_ts: vec![None; num_shards],
        min_ts_ns: None,
        max_ts_ns: None,
    };
    for part in parts {
        let p = part?;
        merged.kept += p.kept;
        merged.dropped += p.dropped;
        if let Some(mn) = p.min_ts_ns {
            merged.min_ts_ns = Some(merged.min_ts_ns.map_or(mn, |m| m.min(mn)));
        }
        if let Some(mx) = p.max_ts_ns {
            merged.max_ts_ns = Some(merged.max_ts_ns.map_or(mx, |m| m.max(mx)));
        }
        for s in 0..num_shards {
            merged.per_shard_kept[s] += p.per_shard_kept[s];
            merged.per_shard_raw_bytes[s] += p.per_shard_raw_bytes[s];
            if let Some(mn) = p.per_shard_min_ts[s] {
                merged.per_shard_min_ts[s] =
                    Some(merged.per_shard_min_ts[s].map_or(mn, |m| m.min(mn)));
            }
            if let Some(mx) = p.per_shard_max_ts[s] {
                merged.per_shard_max_ts[s] =
                    Some(merged.per_shard_max_ts[s].map_or(mx, |m| m.max(mx)));
            }
        }
        for (s, mut b) in p.buckets.into_iter().enumerate() {
            merged.buckets[s].append(&mut b);
        }
    }
    Ok(merged)
}

fn extract_span_project_id(span: &Span) -> String {
    for key in ["project_id", "tenant_id", "org_id", "workspace_id"] {
        if let Some(v) = span.attributes.get(key) {
            let s = json_scalar_str(v);
            if !s.is_empty() {
                return s;
            }
        }
    }
    String::new()
}

fn extract_companion_ts_ns(row: &CustomRow) -> Option<u64> {
    for key in [
        "start_time",
        "start_ns",
        "created_at",
        "first_seen",
        "persisted_at",
        "first_seen_at",
        "updated_at",
        "timestamp",
        "_peerdb_synced_at",
    ] {
        if let Some(v) = row.get(key)
            && !matches!(v, JsonValue::Null)
            && let Some(ns) = parse_timestamp_to_ns(v)
        {
            return Some(ns);
        }
    }
    None
}

fn extract_companion_routing_keys(table_low: &str, row: &CustomRow) -> (String, String) {
    let first_str = |keys: &[&str]| -> String {
        for &k in keys {
            if let Some(v) = row.get(k) {
                let s = json_scalar_str(v);
                if !s.is_empty() && s != "00000000-0000-0000-0000-000000000000" {
                    return s;
                }
            }
        }
        String::new()
    };

    match table_low {
        "traces" | "traces_v2" | "tracer_trace" => {
            let proj = first_str(&["project_id", "tenant_id"]);
            let raw_tid = first_str(&["id", "trace_id"]);
            let trace_hex = if raw_tid.is_empty() {
                String::new()
            } else {
                canonical_shard_key(&raw_tid)
            };
            (proj, trace_hex)
        }
        "tracer_eval_logger" | "tracer_eval_logger_v2" => {
            let proj = first_str(&["project_id", "tracer_project_id", "tenant_id"]);
            let raw_tid = first_str(&["trace_id"]);
            let entity = if !raw_tid.is_empty() {
                canonical_shard_key(&raw_tid)
            } else {
                first_str(&["trace_session_id", "id"])
            };
            (proj, entity)
        }
        "trace_sessions" | "trace_session" => (
            first_str(&["project_id", "tenant_id"]),
            first_str(&["trace_session_id", "id", "external_session_id"]),
        ),
        "end_users" => (
            first_str(&["project_id", "organization_id", "tenant_id"]),
            first_str(&["end_user_id", "user_id", "id"]),
        ),
        "trajectory_items" => (
            first_str(&["project_id", "tenant_id"]),
            first_str(&["scope_id", "item_hash"]),
        ),
        "model_hub_cell" => (
            first_str(&["dataset_id", "project_id"]),
            first_str(&["row_id", "id", "column_id"]),
        ),
        "usage_apicalllog" => (
            first_str(&["organization_id", "workspace_id", "project_id"]),
            first_str(&["log_id", "id"]),
        ),
        _ => (
            first_str(&["project_id", "organization_id", "tenant_id", "dataset_id"]),
            first_str(&["trace_id", "id", "row_id", "item_hash"]),
        ),
    }
}

fn estimate_custom_row_bytes(row: &CustomRow) -> usize {
    row.iter().fold(32usize, |acc, (k, v)| {
        acc.saturating_add(k.len())
            .saturating_add(json::estimate_json_value_bytes(v))
    })
}

fn json_scalar_str(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.trim().to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => f.to_string(),
        JsonValue::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// Open a streaming line reader that transparently decompresses Zstd (`.jsonl.zst`) frames
/// detected by 4-byte Zstd magic `0x28 0xB5 0x2F 0xFD`, or reads plain UTF-8 `.jsonl`.
fn open_jsonl_reader(path: &Path) -> Result<Box<dyn BufRead>> {
    let f = File::open(path).map_err(|e| {
        DbError::Io(std::io::Error::new(
            e.kind(),
            format!("failed opening input file '{}': {e}", path.display()),
        ))
    })?;
    let mut reader = BufReader::with_capacity(256 * 1024, f);
    let magic = reader.fill_buf()?;
    let is_zst = magic.len() >= 4 && magic[0..4] == [0x28, 0xB5, 0x2F, 0xFD];
    if is_zst {
        let dec = zstd::stream::read::Decoder::with_buffer(reader).map_err(|e| {
            DbError::Codec(format!(
                "failed initializing Zstd stream decoder for '{}': {e}",
                path.display()
            ))
        })?;
        Ok(Box::new(BufReader::with_capacity(256 * 1024, dec)))
    } else {
        Ok(Box::new(reader))
    }
}

/// On-disk bytes of every file under `dir` (the `.trajectdb.lock` file excepted), split by
/// component. Its total is the directory's byte size.
fn compute_dir_breakdown(dir: &Path) -> Result<StorageBreakdown> {
    let mut out = StorageBreakdown::default();
    if dir.exists() {
        add_dir_breakdown(dir, Path::new(""), &mut out)?;
    }
    Ok(out)
}

fn add_dir_breakdown(dir: &Path, rel: &Path, out: &mut StorageBreakdown) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let rel_p = rel.join(entry.file_name());
        if p.is_dir() {
            add_dir_breakdown(&p, &rel_p, out)?;
        } else if p.is_file() {
            if p.file_name().and_then(|s| s.to_str()) == Some(".trajectdb.lock") {
                continue;
            }
            let len = p.metadata()?.len();
            out.add_file_with_frame(&rel_p, len, segment_frame_bytes(&p, len));
        }
    }
    Ok(())
}

/// Bytes of the `.tseg` or `.ctseg` file at `path` (`len` bytes long) that are its header,
/// footer directory and trailer, read from the file's own framing:
/// - `.tseg`: an 8-byte header (`TSEG` and the version), a footer directory of `footer_len`
///   bytes, and a 20-byte trailer (`footer_offset` u64, `footer_len` u32, CRC32C u32, `TSEG`);
/// - `.ctseg`: a 64-byte header whose bytes 56..60 hold `dir_len` (u32), a column directory of
///   `dir_len` bytes, and an 8-byte footer (CRC32C u32, `CTSG`).
///
/// Returns 0 for any other file, and for a segment file that is too short, cannot be read or
/// lacks the expected magic, so all of its bytes count as segment data. Never exceeds `len`.
fn segment_frame_bytes(path: &Path, len: u64) -> u64 {
    use std::io::{Read, Seek, SeekFrom};

    const TSEG_MAGIC: &[u8; 4] = b"TSEG";
    const TSEG_HEADER_LEN: u64 = 8;
    const TSEG_TRAILER_LEN: u64 = 20;
    const CTSEG_MAGIC: &[u8; 4] = b"CTSG";
    const CTSEG_HEADER_LEN: u64 = 64;
    const CTSEG_FOOTER_LEN: u64 = 8;

    let is_tseg = match path.extension().and_then(|e| e.to_str()) {
        Some("tseg") => true,
        Some("ctseg") => false,
        _ => return 0,
    };
    let (head_len, tail_len) = if is_tseg {
        (TSEG_HEADER_LEN, TSEG_TRAILER_LEN)
    } else {
        (CTSEG_HEADER_LEN, CTSEG_FOOTER_LEN)
    };
    if len < head_len + tail_len {
        return 0;
    }
    let Ok(mut f) = File::open(path) else {
        return 0;
    };
    let mut head = vec![0u8; head_len as usize];
    let mut tail = vec![0u8; tail_len as usize];
    let read_ok = f.read_exact(&mut head).is_ok()
        && f.seek(SeekFrom::Start(len - tail_len)).is_ok()
        && f.read_exact(&mut tail).is_ok();
    if !read_ok {
        return 0;
    }
    let frame = if is_tseg {
        if &head[0..4] != TSEG_MAGIC || &tail[16..20] != TSEG_MAGIC {
            return 0;
        }
        let footer_len = u32::from_le_bytes([tail[8], tail[9], tail[10], tail[11]]);
        TSEG_HEADER_LEN + u64::from(footer_len) + TSEG_TRAILER_LEN
    } else {
        if &head[0..4] != CTSEG_MAGIC || &tail[4..8] != CTSEG_MAGIC {
            return 0;
        }
        let dir_len = u32::from_le_bytes([head[56], head[57], head[58], head[59]]);
        CTSEG_HEADER_LEN + u64::from(dir_len) + CTSEG_FOOTER_LEN
    };
    frame.min(len)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compound_shard_spreads_single_elephant_project_and_colocates_traces() {
        let num_shards = 4;
        let mut counts = [0usize; 4];
        for t in 0..4_000u32 {
            let tid = format!("000000000000000000000000{:08x}", t);
            let s1 = compound_shard_for("project_elephant_001", &tid, num_shards);
            let s2 = compound_shard_for("project_elephant_001", &tid, num_shards);
            assert_eq!(s1, s2, "same (project_id, trace_id) must stay co-located");
            counts[s1] += 1;
        }
        for (sid, &c) in counts.iter().enumerate() {
            assert!(
                (850..=1150).contains(&c),
                "elephant project shard {sid} skewed: {counts:?}"
            );
        }
    }

    #[test]
    fn test_parse_cutoff_ts_iso8601_and_unix_ns() {
        let iso = parse_cutoff_ts("2026-12-01T12:00:00Z").unwrap();
        let ns = parse_cutoff_ts(&iso.to_string()).unwrap();
        assert_eq!(iso, ns);
        assert!(parse_cutoff_ts("not-a-timestamp").is_err());
    }

    #[test]
    fn storage_breakdown_classifies_every_file_and_sums_to_dir_bytes() {
        let root = std::env::temp_dir().join(format!(
            "tdb_bulk_breakdown_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let files: [(&str, usize); 17] = [
            ("segments/seg_00000001.tseg", 1000),
            ("segments/seg_00000001.tidx", 300),
            ("segments/seg_00000001.tdv", 4),
            ("chunks/merkle_idx/chunks/part_00_00000001.didx", 12),
            ("indexes/fulltext.tidx", 20),
            ("tables/traces/seg_1.ctseg", 200),
            ("tables/traces/seg_1.c8.ctidx", 40),
            ("tables/traces/l1_0001.tsst", 70),
            ("indexes/vectors.tivf", 60),
            ("indexes/vectors.thnsw", 5),
            ("chunks/pack_1.pak", 90),
            ("chunks/pack_1.tidx", 11),
            ("remote_stage/pack_2.tidx", 6),
            ("merkle_idx/0001.idx", 9),
            ("eval_lsm/0001.sst", 33),
            ("wal/0001.log", 3),
            ("MANIFEST", 7),
        ];
        for (rel, len) in files {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, vec![0u8; len]).unwrap();
        }
        fs::write(root.join(".trajectdb.lock"), b"lock").unwrap();

        let b = compute_dir_breakdown(&root).unwrap();
        let _ = fs::remove_dir_all(&root);

        // Zero-filled segment files carry no segment magic, so they have no frame bytes.
        assert_eq!(b.column_segments, 1000);
        assert_eq!(b.table_segments, 200);
        assert_eq!(b.segment_frames, 0);
        assert_eq!(b.table_sstables, 70);
        assert_eq!(b.text_index, 300 + 20 + 40);
        assert_eq!(b.vector_index, 60 + 5);
        // Files under chunks/ and merkle_idx/ are Merkle-DAG bytes whatever their extension,
        // and so is a `pack_*.tidx` pack directory anywhere else; `.didx` runs, which the
        // Merkle-DAG keeps under chunks/merkle_idx/, have their own component.
        assert_eq!(b.merkle_dag, 90 + 11 + 6 + 9);
        assert_eq!(b.disk_index, 12);
        // Files under eval_lsm/ count there, not as generic SSTables.
        assert_eq!(b.eval_lsm, 33);
        assert_eq!(b.wal, 3);
        assert_eq!(b.deletion_vectors, 4);
        assert_eq!(b.other, 7);

        // Every file except the lock file counts exactly once.
        let total: u64 = files.iter().map(|&(_, len)| len as u64).sum();
        assert_eq!(b.total(), total);
        let component_sum: u64 = b.components().iter().map(|&(_, v)| v).sum();
        assert_eq!(component_sum, total);

        let j = b.to_json();
        assert_eq!(j.get("total_bytes").and_then(JsonValue::as_u64), Some(total));
        assert_eq!(
            j.get("excluding_text_index_bytes").and_then(JsonValue::as_u64),
            Some(total - 360)
        );
        assert_eq!(j.get("text_index_bytes").and_then(JsonValue::as_u64), Some(360));

        assert_eq!(j.get("disk_index_bytes").and_then(JsonValue::as_u64), Some(12));
        assert_eq!(j.get("deletion_vectors_bytes").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(j.get("segment_frames_bytes").and_then(JsonValue::as_u64), Some(0));

        let mut sum = StorageBreakdown::default();
        sum.add(&b);
        sum.add(&b);
        assert_eq!(sum.total(), 2 * total);
        assert_eq!(sum.text_index, 720);
        assert_eq!(sum.disk_index, 24);
        assert_eq!(sum.deletion_vectors, 8);

        // A directory that does not exist has no bytes.
        assert_eq!(compute_dir_breakdown(&root).unwrap(), StorageBreakdown::default());
    }

    /// A `.tseg` file laid out as the columnar writer frames it: `TSEG` + version, `body`
    /// section bytes, a `footer`-byte footer directory, then the 20-byte trailer.
    fn framed_tseg(body: usize, footer: usize, footer_len_field: u32) -> Vec<u8> {
        let mut f = b"TSEG".to_vec();
        f.extend_from_slice(&2u32.to_le_bytes());
        f.extend(std::iter::repeat_n(7u8, body + footer));
        f.extend_from_slice(&((8 + body) as u64).to_le_bytes());
        f.extend_from_slice(&footer_len_field.to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(b"TSEG");
        f
    }

    /// A `.ctseg` file laid out as the table writer frames it: a 64-byte header with `dir_len`
    /// at bytes 56..60, the directory, `blocks` column bytes, then CRC32C + `CTSG`.
    fn framed_ctseg(dir_len: usize, blocks: usize) -> Vec<u8> {
        let mut f = b"CTSG".to_vec();
        f.extend_from_slice(&2u32.to_le_bytes());
        f.extend(std::iter::repeat_n(0u8, 48));
        f.extend_from_slice(&(dir_len as u32).to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(f.len(), 64);
        f.extend(std::iter::repeat_n(3u8, dir_len + blocks));
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(b"CTSG");
        f
    }

    #[test]
    fn storage_breakdown_splits_segment_headers_and_footers() {
        let root = std::env::temp_dir().join(format!(
            "tdb_bulk_breakdown_frames_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let files: [(&str, Vec<u8>); 5] = [
            // 8 header + 30 footer + 20 trailer = 58 frame bytes around 500 body bytes.
            ("segments/seg_00000001.tseg", framed_tseg(500, 30, 30)),
            // 64 header + 40 directory + 8 footer = 112 frame bytes around 300 block bytes.
            ("tables/traces/seg_1.ctseg", framed_ctseg(40, 300)),
            // No magic: every byte is segment data.
            ("segments/seg_00000002.tseg", vec![0u8; 100]),
            // Shorter than a `.ctseg` header and footer: every byte is segment data.
            ("tables/traces/seg_2.ctseg", b"CTSG".to_vec()),
            // A footer length past the end of the file is capped at the file length.
            ("segments/seg_00000003.tseg", framed_tseg(10, 0, u32::MAX)),
        ];
        for (rel, bytes) in &files {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
        }

        let b = compute_dir_breakdown(&root).unwrap();
        let _ = fs::remove_dir_all(&root);

        let capped: u64 = 8 + 10 + 20;
        assert_eq!(b.segment_frames, 58 + 112 + capped);
        assert_eq!(b.column_segments, 500 + 100);
        assert_eq!(b.table_segments, 300 + 4);
        let total: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        assert_eq!(b.total(), total);

        // Frame bytes passed for a file that is not a segment are ignored.
        let mut other = StorageBreakdown::default();
        other.add_file_with_frame(Path::new("MANIFEST"), 10, 4);
        assert_eq!((other.other, other.segment_frames), (10, 0));
    }
}
