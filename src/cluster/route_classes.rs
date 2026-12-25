//! Routing classes for coordinator REST routes that have no dedicated handler.
//!
//! Each route listed here declares how a coordinator serves it on a sharded cluster, following
//! the routing rules of systems such as Vitess:
//!
//! * [`RouteClass::Keyed`]: the request goes to the one shard that owns its key.
//! * [`RouteClass::SplitByKey`]: each item of a batch goes to the shard that owns that item.
//! * [`RouteClass::ScatterMerge`]: every shard answers and the coordinator merges the answers.
//! * [`RouteClass::NodeLocalAdmin`]: every shard runs the request on its own node and the
//!   coordinator returns one result per shard. A node-local read never enters a Raft log; Multi-Raft
//!   replicas refuse direct writes, so a node-local write still goes through each group's log.
//! * [`RouteClass::Reference`]: data that every shard holds in full. Writes go to every shard and
//!   reads go to one shard.
//! * [`RouteClass::PerShardCatalog`]: catalog entries stored independently on each shard (such as
//!   stream sources). Reads gather every shard's entries tagged with `shard_id`, and deletes visit
//!   every shard so leftover entries on any shard are removed.
//! * [`RouteClass::Refused`]: a read or write whose per-shard results or effects cannot be combined
//!   into the single-node answer. A coordinator with more than one shard answers `501` with the
//!   reason; when `single_shard_ok` is true and the ring has one shard, a read is forwarded to it
//!   and a write is forwarded to it unless a shard is being added.
//!
//! [`classify`] is a pure function of the method, path and body, so the table is checked by unit
//! tests and against the documented route index. A path that it does not know returns `None` and
//! the coordinator answers `404`.

use std::collections::{BTreeMap, HashSet};

use crate::cluster::sharding::canonical_shard_key;
use crate::codec::json::{self, JsonValue};

/// Whether a route changes stored state. Write routes keep the coordinator's write fences (the
/// Raft control-plane lease check); read routes are never proposed to a Multi-Raft log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// Where a keyed route finds its routing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// The first non-empty string at one of these JSON body paths. `a.b` reads field `b` of the
    /// object in field `a`. The value is canonicalized like a trace ID.
    BodyField(&'static [&'static str]),
    /// The coordinator creates a trace ID, routes the request to the shard that owns it, and
    /// passes it to that shard in the `trace_id` query parameter.
    CoordinatorTraceId,
}

/// How a split route divides its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Splitter {
    /// `POST /api/v1/edge/sync` with `mode: push`: spans by trace, memories by user, chunks by
    /// content hash.
    EdgeSyncPush,
}

/// How a scatter route merges the shard answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Merger {
    /// `POST /api/v1/edge/sync` with `mode: manifest`: a chunk is present when any shard holds it.
    EdgeSyncManifest,
    /// The first successful answer, asking first the shard that owns the key at the first of these
    /// body paths, then the other shards in shard order. Exact when the requested object lives on
    /// one shard, which keyed ingest guarantees; asking the owner first prefers the copy that
    /// keyed ingest last wrote over a copy an older broadcast left on another shard.
    FirstSuccess(&'static [&'static str]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteClass {
    Keyed(KeySource),
    SplitByKey(Splitter),
    ScatterMerge(Merger),
    NodeLocalAdmin,
    Reference,
    PerShardCatalog,
    /// `single_shard_ok`: a coordinator with exactly one shard forwards the request to it (for a
    /// write, only when no shard is being added), since that shard's answer is the cluster answer.
    Refused {
        reason: &'static str,
        single_shard_ok: bool,
    },
}

impl RouteClass {
    pub fn name(&self) -> &'static str {
        match self {
            RouteClass::Keyed(_) => "keyed",
            RouteClass::SplitByKey(_) => "split_by_key",
            RouteClass::ScatterMerge(_) => "scatter_merge",
            RouteClass::NodeLocalAdmin => "node_local_admin",
            RouteClass::Reference => "reference",
            RouteClass::PerShardCatalog => "per_shard_catalog",
            RouteClass::Refused { .. } => "refused",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteRule {
    pub class: RouteClass,
    pub access: Access,
}

impl RouteRule {
    pub fn is_write(&self) -> bool {
        self.access == Access::Write
    }
}

/// Path prefixes whose routes are all declared in [`classify`], except the routes in
/// [`DEDICATED_ROUTES`], which the coordinator serves with their own handlers.
pub const FAMILY_PREFIXES: &[&str] = &[
    "/api/v1/streaming",
    "/api/v1/cluster/geo",
    "/api/v1/lake",
    "/api/v1/alerts",
    "/api/v1/analytics",
    "/api/v1/branches",
    "/api/v1/compaction",
    "/api/v1/edge",
    "/api/v1/iceberg",
    "/api/v1/merkle",
    "/api/v1/replication",
    "/api/v1/robotics",
    "/api/v1/training",
    "/api/v1/rl/rollout-forest",
    "/api/v1/admin/backup",
    "/api/v1/admin/migrations",
    "/v1/config",
    "/v1/namespaces",
    "/v1/trajectdb/namespaces",
];

/// Routes under [`FAMILY_PREFIXES`] that the coordinator serves before consulting [`classify`].
/// `{id}` stands for one path segment.
pub const DEDICATED_ROUTES: &[(&str, &str)] = &[
    ("POST", "/api/v1/robotics/frames"),
    ("POST", "/api/v1/robotics/plans"),
    ("GET", "/api/v1/robotics/episodes/{id}/lerobot"),
    ("GET", "/api/v1/admin/migrations"),
    ("POST", "/api/v1/admin/migrations/record"),
    ("POST", "/api/v1/branches/{id}/spans"),
    ("GET", "/api/v1/branches/{id}/spans"),
    ("GET", "/api/v1/branches/{id}/traces/{id}"),
    ("GET", "/api/v1/iceberg/schedules"),
    ("POST", "/api/v1/iceberg/schedules"),
    ("DELETE", "/api/v1/iceberg/schedules/{id}"),
];

const MERKLE_REASON: &str = "Merkle-DAG analyses count shared DAG nodes, rank across every \
     trajectory and report shard-local node indexes, so per-shard results cannot be combined \
     into the single-node answer";
const BM25_REASON: &str = "BM25 scores use corpus-wide term statistics, which differ on each \
     shard, so per-shard rankings cannot be combined into the single-node ranking";
const ANALYTICS_REASON: &str = "this analysis needs every row in one place (distributions, \
     change points, correlations, cohorts, KV-cache prefixes and agent loops span all traces), \
     so per-shard results cannot be combined into the single-node answer; use SQL aggregates \
     through /api/v1/query or run it on a single node";
const ROLLOUT_FOREST_REASON: &str = "a rollout forest joins every trace of a prompt group, and \
     those traces live on different shards; use SQL ROLLOUT_FOREST on a single node";
const SCENARIO_MINING_REASON: &str = "scenario mining ranks matches across every episode, so \
     per-shard results cannot be combined into the single-node answer";
const NODE_STREAM_REASON: &str = "this stream and its cursor belong to one node; connect to each \
     shard node's own listener";
const BRANCH_DIFF_REASON: &str = "each shard keeps a branch over the rows it holds, so one \
     shard's branch diff is not the cluster answer; run the diff on each shard node";
const ROLLUP_QUERY_REASON: &str = "a streaming rollup view aggregates the rows each shard \
     ingested, so one shard's view is not the cluster answer; query the base table with SQL \
     through /api/v1/query";
const STREAM_SOURCE_REASON: &str = "each shard would run its own consumer; send the messages to \
     this coordinator's ingest API, for example `/v1/traces`";
const MAX_STREAM_SOURCE_CLASSIFY_BODY_BYTES: usize = 1024 * 1024;

const fn rule(class: RouteClass, access: Access) -> Option<RouteRule> {
    Some(RouteRule { class, access })
}

const fn refused(reason: &'static str) -> Option<RouteRule> {
    rule(
        RouteClass::Refused {
            reason,
            single_shard_ok: true,
        },
        Access::Read,
    )
}

/// The routing rule of `method path`, or `None` when the coordinator serves it elsewhere or does
/// not know it. `HEAD` is classified like `GET`. The body decides between the two modes of
/// `POST /api/v1/edge/sync` and whether `POST /api/v1/streaming/sources` pauses a source
/// (`"enabled": false`, kept as `Reference`) or registers an active consumer (`Refused`).
pub fn classify(method: &str, path: &str, body: &[u8]) -> Option<RouteRule> {
    use Access::{Read, Write};
    use RouteClass::{Keyed, NodeLocalAdmin, PerShardCatalog, Reference, ScatterMerge, SplitByKey};

    let method = if method.eq_ignore_ascii_case("HEAD") {
        "GET"
    } else {
        method
    };
    let trimmed = path.trim_matches('/');
    let segs: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };
    let s = |i: usize| segs.get(i).copied().unwrap_or("");

    // Iceberg REST catalog: every node holds the same catalog (both unprefixed `/v1/...`
    // and prefix-qualified `/v1/trajectdb/...` matching `GET /v1/config` overrides.prefix).
    if s(0) == "v1" {
        let has_prefix = segs.get(1) == Some(&"trajectdb");
        let rest = if has_prefix { &segs[2..] } else { &segs[1..] };
        return match (method, rest) {
            ("GET", ["config"]) if !has_prefix => rule(Reference, Read),
            ("GET", ["namespaces"])
            | ("GET" | "HEAD", ["namespaces", _])
            | ("GET", ["namespaces", _, "tables"])
            | ("GET" | "HEAD", ["namespaces", _, "tables", _]) => rule(Reference, Read),
            ("POST", ["namespaces"])
            | ("POST", ["namespaces", _, "tables"])
            | ("POST", ["namespaces", _, "tables", _])
            | ("DELETE", ["namespaces", _])
            | ("DELETE", ["namespaces", _, "tables", _]) => rule(Reference, Write),
            _ => None,
        };
    }
    if s(0) != "api" || s(1) != "v1" {
        return None;
    }
    let family = s(2);
    let tail_ref: Vec<&str> = segs.iter().skip(3).copied().collect();
    match family {
        "streaming" => match (method, tail_ref.as_slice()) {
            ("GET", ["rollups" | "cdc-sinks"]) => rule(Reference, Read),
            ("POST", ["rollups" | "cdc-sinks"]) => rule(Reference, Write),
            ("DELETE", ["rollups" | "cdc-sinks", _]) => rule(Reference, Write),
            ("GET", ["sources"]) => rule(PerShardCatalog, Read),
            ("POST", ["sources"]) => {
                if stream_source_post_disables(body) {
                    rule(Reference, Write)
                } else {
                    rule(
                        RouteClass::Refused {
                            reason: STREAM_SOURCE_REASON,
                            single_shard_ok: true,
                        },
                        Write,
                    )
                }
            }
            ("DELETE", ["sources", _]) => rule(PerShardCatalog, Write),
            ("GET", ["cdc-sinks", "stats"]) => rule(NodeLocalAdmin, Read),
            ("POST", ["cdc-sinks", _, "replay-dlq"]) => rule(NodeLocalAdmin, Write),
            ("GET", ["rollups", _, "query"]) => refused(ROLLUP_QUERY_REASON),
            _ => None,
        },
        "cluster" => match (method, tail_ref.as_slice()) {
            ("GET", ["geo", "policies"]) => rule(Reference, Read),
            ("POST", ["geo", "policies"]) => rule(Reference, Write),
            ("DELETE", ["geo", "policies", _]) => rule(Reference, Write),
            ("GET", ["geo", "status"]) => rule(NodeLocalAdmin, Read),
            _ => None,
        },
        "lake" => match (method, tail_ref.as_slice()) {
            ("GET", ["external-tables"]) => rule(Reference, Read),
            ("POST", ["external-tables"]) => rule(Reference, Write),
            ("DELETE", ["external-tables", _]) => rule(Reference, Write),
            // External tables are registered on every node and read the same external files.
            ("POST", ["query"]) => rule(Reference, Read),
            _ => None,
        },
        "alerts" => match (method, tail_ref.as_slice()) {
            ("GET", []) => rule(Reference, Read),
            ("POST", []) | ("POST", ["drop"]) => rule(Reference, Write),
            ("DELETE", [_]) => rule(Reference, Write),
            // Each shard evaluates alert rules over the rows it holds and keeps its own history.
            ("GET", ["history"]) => rule(NodeLocalAdmin, Read),
            ("GET", ["stream"]) => refused(NODE_STREAM_REASON),
            _ => None,
        },
        // Every shard creates, merges and drops a branch over the rows it holds.
        "branches" => match (method, tail_ref.as_slice()) {
            ("GET", []) => rule(Reference, Read),
            ("POST", ["diff"]) => refused(BRANCH_DIFF_REASON),
            ("POST", []) | ("POST", ["merge"]) | ("POST", ["drop"]) => rule(Reference, Write),
            // Branch names may contain `/`.
            ("DELETE", [_, ..]) => rule(Reference, Write),
            _ => None,
        },
        "compaction" => match (method, tail_ref.as_slice()) {
            ("POST", ["record"]) => rule(
                Keyed(KeySource::BodyField(&["edge.trace_id", "trace_id"])),
                Write,
            ),
            ("POST", ["analyze"]) | ("POST", ["rehydrate"]) => {
                rule(Keyed(KeySource::BodyField(&["trace_id"])), Read)
            }
            _ => None,
        },
        "edge" => match (method, tail_ref.as_slice()) {
            ("POST", ["sync"]) => {
                // A push body can be tens of MiB; parse it only when it can name the manifest mode.
                let may_be_manifest = body.windows(8).any(|w| w == b"manifest");
                if may_be_manifest && edge_sync_mode(body).as_deref() == Some("manifest") {
                    rule(ScatterMerge(Merger::EdgeSyncManifest), Read)
                } else {
                    rule(SplitByKey(Splitter::EdgeSyncPush), Write)
                }
            }
            _ => None,
        },
        "iceberg" => match (method, tail_ref.as_slice()) {
            // Each shard exports the query result over the rows it holds.
            ("POST", ["export"]) => rule(NodeLocalAdmin, Write),
            ("POST" | "DELETE", ["v1", "namespaces", _, "tables", _, "refs", ..]) => {
                rule(Reference, Write)
            }
            _ => None,
        },
        "merkle" => match (method, tail_ref.as_slice()) {
            ("POST", ["bm25"]) => refused(BM25_REASON),
            ("POST", ["causal-forks" | "scan-patterns" | "scan-pii" | "simulate-kv"]) => {
                refused(MERKLE_REASON)
            }
            _ => None,
        },
        "analytics" => match (method, tail_ref.as_slice()) {
            ("GET", ["agent-loops" | "kv-cache"]) => refused(ANALYTICS_REASON),
            ("POST", ["changepoints" | "cohort-retention" | "correlation" | "drift"]) => {
                refused(ANALYTICS_REASON)
            }
            _ => None,
        },
        "rl" => match (method, tail_ref.as_slice()) {
            ("POST", ["rollout-forest"]) => refused(ROLLOUT_FOREST_REASON),
            _ => None,
        },
        "replication" => match (method, tail_ref.as_slice()) {
            ("GET", ["wal"]) => refused(NODE_STREAM_REASON),
            _ => None,
        },
        "robotics" => match (method, tail_ref.as_slice()) {
            ("POST", ["mcap"]) => rule(Keyed(KeySource::CoordinatorTraceId), Write),
            // A rig's cameras share the rig's shard, so a rig slice reads one shard.
            ("POST", ["video", "ingest"]) => {
                rule(Keyed(KeySource::BodyField(&["rig_id", "track_id"])), Write)
            }
            ("POST", ["video", "slice"]) => rule(
                ScatterMerge(Merger::FirstSuccess(&[
                    "track_or_rig",
                    "track_id",
                    "rig_id",
                    "target",
                ])),
                Read,
            ),
            // Spatial entries are kept on every shard, so one shard answers a spatial query.
            ("POST", ["spatial", "ingest"]) => rule(Reference, Write),
            ("POST", ["spatial", "query"]) => rule(Reference, Read),
            ("POST", ["scenarios", "mine"]) => refused(SCENARIO_MINING_REASON),
            ("POST", ["flight-recorder", "policy"]) => rule(Reference, Write),
            ("GET", ["flight-recorder", "policies"]) => rule(Reference, Read),
            _ => None,
        },
        "training" => match (method, tail_ref.as_slice()) {
            // Exports a shared-memory ring on each node's own host.
            ("POST", ["dlpack", "export"]) => rule(NodeLocalAdmin, Write),
            // Priorities are kept on every shard, so one shard samples the whole buffer.
            ("POST", ["per", "priorities"]) => rule(Reference, Write),
            ("POST", ["per", "sample"]) => rule(Reference, Read),
            ("GET" | "POST", ["grpo", "stream"]) => refused(NODE_STREAM_REASON),
            ("GET", ["stream", "stats"]) => rule(NodeLocalAdmin, Read),
            _ => None,
        },
        "admin" => match (method, tail_ref.as_slice()) {
            ("POST", ["backup"]) => rule(NodeLocalAdmin, Write),
            ("POST", ["migrations", "rollback"]) => rule(Reference, Write),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a `POST /api/v1/streaming/sources` body is a JSON object up to 1 MiB whose top-level
/// `enabled` field is boolean `false`.
fn stream_source_post_disables(body: &[u8]) -> bool {
    if body.len() > MAX_STREAM_SOURCE_CLASSIFY_BODY_BYTES {
        return false;
    }
    if !body.windows(5).any(|w| w == b"false") {
        return false;
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let Ok(val) = json::parse(text) else {
        return false;
    };
    val.get("enabled").and_then(JsonValue::as_bool) == Some(false)
}

/// The `mode` string of an `edge/sync` body, if the body is a JSON object that has one.
pub fn edge_sync_mode(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let val = json::parse(text).ok()?;
    val.get("mode").and_then(|v| v.as_str()).map(str::to_string)
}

/// The first non-empty string found at one of `paths` in `body` (see [`KeySource::BodyField`]).
pub fn first_body_string(body: &JsonValue, paths: &[&str]) -> Option<String> {
    for p in paths {
        let mut cur = Some(body);
        for part in p.split('.') {
            cur = cur.and_then(|v| v.get(part));
        }
        if let Some(s) = cur
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

/// The field name reported when a keyed request has no key: the last segment of the last path.
pub fn key_field_label<'a>(paths: &[&'a str]) -> &'a str {
    paths
        .last()
        .and_then(|p| p.rsplit('.').next())
        .unwrap_or("key")
}

/// Body of the `501` answer for a refused route.
pub fn refused_body(method: &str, path: &str, reason: &str) -> String {
    let mut out = BTreeMap::new();
    out.insert(
        "error".into(),
        JsonValue::String(format!(
            "{method} {path} is not served by a coordinator with more than one shard: {reason}"
        )),
    );
    out.insert("route_class".into(), JsonValue::String("refused".into()));
    JsonValue::Object(out).to_canonical_string()
}

/// The routing key of an `edge/sync` memory: its `user_id`, as `POST /api/v1/memories/recall`
/// routes it, or `default` when it has none.
pub fn edge_sync_memory_key(memory: &JsonValue) -> String {
    memory
        .get("user_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(canonical_shard_key)
        .unwrap_or_else(|| "default".to_string())
}

/// Split an `edge/sync` push into one body per shard. `span_key` gives a span's partition key
/// and `route` maps a key to its shard. Spans go by trace, memories by user and chunks by their
/// lowercase content hash, so repeated uploads of a chunk reach the same shard. Every other
/// top-level field is copied into each part, and items keep their order. Returns the message of
/// the single-node `400` when a chunk has no `hash` string, and an error when a key has no shard.
pub fn split_edge_sync_push(
    body: &JsonValue,
    span_key: impl Fn(&JsonValue) -> String,
    route: impl Fn(&str) -> Option<u32>,
) -> std::result::Result<BTreeMap<u32, JsonValue>, String> {
    let Some(fields) = body.as_object() else {
        return Err("expected JSON object request body".into());
    };
    let mut parts: BTreeMap<u32, BTreeMap<&'static str, Vec<JsonValue>>> = BTreeMap::new();
    let mut place = |kind: &'static str, key: &str, item: &JsonValue| -> std::result::Result<(), String> {
        let sid = route(key).ok_or_else(|| "coordinator has no shards configured".to_string())?;
        parts
            .entry(sid)
            .or_default()
            .entry(kind)
            .or_default()
            .push(item.clone());
        Ok(())
    };
    if let Some(chunks) = body.get("chunks").and_then(|v| v.as_array()) {
        for item in chunks.iter() {
            let Some(hash) = item.get("hash").and_then(|v| v.as_str()) else {
                return Err("chunk entry missing required 'hash' string".into());
            };
            place("chunks", &hash.trim().to_ascii_lowercase(), item)?;
        }
    }
    if let Some(spans) = body.get("spans").and_then(|v| v.as_array()) {
        for item in spans.iter() {
            place("spans", &span_key(item), item)?;
        }
    }
    if let Some(memories) = body.get("memories").and_then(|v| v.as_array()) {
        for item in memories.iter() {
            place("memories", &edge_sync_memory_key(item), item)?;
        }
    }
    let mut out = BTreeMap::new();
    for (sid, kinds) in parts {
        let mut obj: BTreeMap<String, JsonValue> = fields
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "chunks" | "spans" | "memories"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (kind, items) in kinds {
            obj.insert(kind.to_string(), JsonValue::Array(items));
        }
        out.insert(sid, JsonValue::Object(obj));
    }
    Ok(out)
}

/// Combine the shard answers of a split `edge/sync` push into the single-node answer shape.
pub fn merge_edge_sync_push(results: &[JsonValue]) -> JsonValue {
    let mut out = BTreeMap::new();
    out.insert("ok".into(), JsonValue::Bool(true));
    for key in [
        "ingested_spans",
        "ingested_memories",
        "ingested_chunks",
        "deduped_chunks",
    ] {
        let total: i64 = results
            .iter()
            .map(|r| r.get(key).and_then(|v| v.as_i64()).unwrap_or(0))
            .sum();
        out.insert(key.into(), JsonValue::Int(total));
    }
    JsonValue::Object(out)
}

/// The row limit a single node applies to `cloud_spans` and `cloud_memories` in a manifest.
pub const EDGE_SYNC_MANIFEST_ROW_LIMIT: usize = 500;

/// Combine the shard answers of an `edge/sync` manifest. A requested chunk is present when any
/// shard reports it present; present and missing hashes keep the request order, as on a single
/// node. `cloud_spans` and `cloud_memories` are concatenated and cut to the single-node limit,
/// and each appears only when a shard returned it.
pub fn merge_edge_sync_manifest(request: &JsonValue, results: &[JsonValue]) -> JsonValue {
    let mut present_any: HashSet<String> = HashSet::new();
    for r in results {
        if let Some(arr) = r.get("present_chunk_hashes").and_then(|v| v.as_array()) {
            for h in arr.iter() {
                if let Some(s) = h.as_str() {
                    present_any.insert(s.to_ascii_lowercase());
                }
            }
        }
    }
    let mut present = Vec::new();
    let mut missing = Vec::new();
    if let Some(arr) = request.get("chunk_hashes").and_then(|v| v.as_array()) {
        for h in arr.iter() {
            let Some(s) = h.as_str() else { continue };
            let canonical = s.trim().to_ascii_lowercase();
            if present_any.contains(&canonical) {
                present.push(JsonValue::String(canonical));
            } else {
                missing.push(JsonValue::String(canonical));
            }
        }
    }
    let mut out = BTreeMap::new();
    out.insert("ok".into(), JsonValue::Bool(true));
    out.insert("mode".into(), JsonValue::String("manifest".into()));
    out.insert("present_chunk_hashes".into(), JsonValue::Array(present));
    out.insert("missing_chunk_hashes".into(), JsonValue::Array(missing));
    for key in ["cloud_spans", "cloud_memories"] {
        let mut seen = false;
        let mut rows = Vec::new();
        for r in results {
            if let Some(arr) = r.get(key).and_then(|v| v.as_array()) {
                seen = true;
                rows.extend(arr.iter().cloned());
            }
        }
        if seen {
            rows.truncate(EDGE_SYNC_MANIFEST_ROW_LIMIT);
            out.insert(key.into(), JsonValue::Array(rows));
        }
    }
    JsonValue::Object(out)
}

/// One shard's answer to a node-local request. A transport failure is reported as status `502`
/// with the error text as the body.
#[derive(Debug, Clone)]
pub struct NodeLocalResult {
    pub shard_id: u32,
    pub status: u16,
    pub body: Vec<u8>,
}

/// The coordinator answer to a node-local request: one entry per shard in shard order, each with
/// its status and its body (parsed as JSON when possible). The status is the first shard's when
/// every shard succeeded, otherwise the first failing shard's.
pub fn node_local_response(results: &[NodeLocalResult]) -> (u16, JsonValue) {
    let mut sorted: Vec<&NodeLocalResult> = results.iter().collect();
    sorted.sort_by_key(|r| r.shard_id);
    let mut shards = Vec::with_capacity(sorted.len());
    let mut ok = 0i64;
    let mut status: Option<u16> = None;
    let mut first_failure: Option<u16> = None;
    for r in &sorted {
        let success = (200..300).contains(&r.status);
        if success {
            ok += 1;
            status.get_or_insert(r.status);
        } else {
            first_failure.get_or_insert(r.status);
        }
        let text = String::from_utf8_lossy(&r.body).into_owned();
        let body = json::parse(&text).unwrap_or(JsonValue::String(text));
        let mut m = BTreeMap::new();
        m.insert("shard_id".into(), JsonValue::Int(r.shard_id as i64));
        m.insert("status".into(), JsonValue::Int(r.status as i64));
        m.insert("body".into(), body);
        shards.push(JsonValue::Object(m));
    }
    let mut out = BTreeMap::new();
    out.insert(
        "route_class".into(),
        JsonValue::String("node_local_admin".into()),
    );
    out.insert("shards_ok".into(), JsonValue::Int(ok));
    out.insert("total_shards".into(), JsonValue::Int(sorted.len() as i64));
    out.insert("shards".into(), JsonValue::Array(shards));
    let code = first_failure.or(status).unwrap_or(200);
    (code, JsonValue::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class_of(method: &str, path: &str) -> Option<(&'static str, Access)> {
        classify(method, path, b"{}").map(|r| (r.class.name(), r.access))
    }

    #[test]
    fn every_former_prefix_route_has_a_declared_class() {
        use Access::{Read, Write};
        let expected: &[(&str, &str, &str, Access)] = &[
            ("GET", "/api/v1/streaming/rollups", "reference", Read),
            ("POST", "/api/v1/streaming/rollups", "reference", Write),
            ("DELETE", "/api/v1/streaming/rollups/r1", "reference", Write),
            ("GET", "/api/v1/streaming/rollups/r1/query", "refused", Read),
            ("GET", "/api/v1/streaming/sources", "per_shard_catalog", Read),
            ("POST", "/api/v1/streaming/sources", "refused", Write),
            ("DELETE", "/api/v1/streaming/sources/s1", "per_shard_catalog", Write),
            ("GET", "/api/v1/streaming/cdc-sinks", "reference", Read),
            ("POST", "/api/v1/streaming/cdc-sinks", "reference", Write),
            ("GET", "/api/v1/streaming/cdc-sinks/stats", "node_local_admin", Read),
            ("POST", "/api/v1/streaming/cdc-sinks/c1/replay-dlq", "node_local_admin", Write),
            ("DELETE", "/api/v1/streaming/cdc-sinks/c1", "reference", Write),
            ("GET", "/api/v1/cluster/geo/policies", "reference", Read),
            ("POST", "/api/v1/cluster/geo/policies", "reference", Write),
            ("DELETE", "/api/v1/cluster/geo/policies/t1", "reference", Write),
            ("GET", "/api/v1/cluster/geo/status", "node_local_admin", Read),
            ("GET", "/api/v1/lake/external-tables", "reference", Read),
            ("POST", "/api/v1/lake/external-tables", "reference", Write),
            ("DELETE", "/api/v1/lake/external-tables/x", "reference", Write),
            ("POST", "/api/v1/lake/query", "reference", Read),
            ("GET", "/api/v1/alerts", "reference", Read),
            ("POST", "/api/v1/alerts", "reference", Write),
            ("POST", "/api/v1/alerts/drop", "reference", Write),
            ("GET", "/api/v1/alerts/history", "node_local_admin", Read),
            ("GET", "/api/v1/alerts/stream", "refused", Read),
            ("DELETE", "/api/v1/alerts/a1", "reference", Write),
            ("GET", "/api/v1/analytics/agent-loops", "refused", Read),
            ("POST", "/api/v1/analytics/changepoints", "refused", Read),
            ("POST", "/api/v1/analytics/cohort-retention", "refused", Read),
            ("POST", "/api/v1/analytics/correlation", "refused", Read),
            ("POST", "/api/v1/analytics/drift", "refused", Read),
            ("GET", "/api/v1/analytics/kv-cache", "refused", Read),
            ("GET", "/api/v1/branches", "reference", Read),
            ("POST", "/api/v1/branches", "reference", Write),
            ("POST", "/api/v1/branches/diff", "refused", Read),
            ("POST", "/api/v1/branches/drop", "reference", Write),
            ("POST", "/api/v1/branches/merge", "reference", Write),
            ("DELETE", "/api/v1/branches/exp/grpo-v4", "reference", Write),
            ("POST", "/api/v1/compaction/analyze", "keyed", Read),
            ("POST", "/api/v1/compaction/record", "keyed", Write),
            ("POST", "/api/v1/compaction/rehydrate", "keyed", Read),
            ("POST", "/api/v1/edge/sync", "split_by_key", Write),
            ("POST", "/api/v1/iceberg/export", "node_local_admin", Write),
            (
                "POST",
                "/api/v1/iceberg/v1/namespaces/n/tables/t/refs",
                "reference",
                Write,
            ),
            (
                "DELETE",
                "/api/v1/iceberg/v1/namespaces/n/tables/t/refs/main",
                "reference",
                Write,
            ),
            ("POST", "/api/v1/merkle/bm25", "refused", Read),
            ("POST", "/api/v1/merkle/causal-forks", "refused", Read),
            ("POST", "/api/v1/merkle/scan-patterns", "refused", Read),
            ("POST", "/api/v1/merkle/scan-pii", "refused", Read),
            ("POST", "/api/v1/merkle/simulate-kv", "refused", Read),
            ("GET", "/api/v1/replication/wal", "refused", Read),
            ("POST", "/api/v1/rl/rollout-forest", "refused", Read),
            ("GET", "/api/v1/robotics/flight-recorder/policies", "reference", Read),
            ("POST", "/api/v1/robotics/flight-recorder/policy", "reference", Write),
            ("POST", "/api/v1/robotics/mcap", "keyed", Write),
            ("POST", "/api/v1/robotics/scenarios/mine", "refused", Read),
            ("POST", "/api/v1/robotics/spatial/ingest", "reference", Write),
            ("POST", "/api/v1/robotics/spatial/query", "reference", Read),
            ("POST", "/api/v1/robotics/video/ingest", "keyed", Write),
            ("POST", "/api/v1/robotics/video/slice", "scatter_merge", Read),
            ("POST", "/api/v1/training/dlpack/export", "node_local_admin", Write),
            ("GET", "/api/v1/training/grpo/stream", "refused", Read),
            ("POST", "/api/v1/training/grpo/stream", "refused", Read),
            ("POST", "/api/v1/training/per/priorities", "reference", Write),
            ("POST", "/api/v1/training/per/sample", "reference", Read),
            ("GET", "/api/v1/training/stream/stats", "node_local_admin", Read),
            ("POST", "/api/v1/admin/backup", "node_local_admin", Write),
            ("POST", "/api/v1/admin/migrations/rollback", "reference", Write),
            ("GET", "/v1/config", "reference", Read),
            ("GET", "/v1/namespaces", "reference", Read),
            ("POST", "/v1/namespaces", "reference", Write),
            ("GET", "/v1/namespaces/ns", "reference", Read),
            ("DELETE", "/v1/namespaces/ns", "reference", Write),
            ("GET", "/v1/namespaces/ns/tables", "reference", Read),
            ("POST", "/v1/namespaces/ns/tables", "reference", Write),
            ("GET", "/v1/namespaces/ns/tables/t", "reference", Read),
            ("POST", "/v1/namespaces/ns/tables/t", "reference", Write),
            ("DELETE", "/v1/namespaces/ns/tables/t", "reference", Write),
            ("GET", "/v1/trajectdb/namespaces", "reference", Read),
            ("POST", "/v1/trajectdb/namespaces", "reference", Write),
            ("GET", "/v1/trajectdb/namespaces/ns", "reference", Read),
            ("HEAD", "/v1/trajectdb/namespaces/ns", "reference", Read),
            ("DELETE", "/v1/trajectdb/namespaces/ns", "reference", Write),
            ("GET", "/v1/trajectdb/namespaces/ns/tables", "reference", Read),
            ("POST", "/v1/trajectdb/namespaces/ns/tables", "reference", Write),
            ("GET", "/v1/trajectdb/namespaces/ns/tables/t", "reference", Read),
            ("HEAD", "/v1/trajectdb/namespaces/ns/tables/t", "reference", Read),
            ("POST", "/v1/trajectdb/namespaces/ns/tables/t", "reference", Write),
            ("DELETE", "/v1/trajectdb/namespaces/ns/tables/t", "reference", Write),
        ];
        for (method, path, class, access) in expected {
            assert_eq!(
                class_of(method, path),
                Some((*class, *access)),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn head_is_classified_like_get_and_unknown_paths_are_not_classified() {
        assert_eq!(
            class_of("HEAD", "/api/v1/alerts"),
            class_of("GET", "/api/v1/alerts")
        );
        for (method, path) in [
            ("GET", "/api/v1/alerts/history/extra"),
            ("PUT", "/api/v1/branches"),
            ("GET", "/api/v1/merkle/bm25"),
            ("POST", "/api/v1/robotics/frames"),
            ("POST", "/api/v1/robotics/plans"),
            ("GET", "/api/v1/admin/migrations"),
            ("POST", "/api/v1/admin/migrations/record"),
            ("GET", "/api/v1/query"),
            ("POST", "/api/v1/spans"),
            ("GET", "/v1/namespaces/ns/views/v"),
            ("GET", "/api/v1/internal/shard/export"),
            ("GET", "/"),
        ] {
            assert_eq!(class_of(method, path), None, "{method} {path}");
        }
    }

    #[test]
    fn read_posts_are_reads_and_ingest_posts_are_writes() {
        for path in [
            "/api/v1/merkle/scan-pii",
            "/api/v1/analytics/drift",
            "/api/v1/rl/rollout-forest",
            "/api/v1/robotics/spatial/query",
            "/api/v1/robotics/video/slice",
            "/api/v1/training/per/sample",
            "/api/v1/branches/diff",
            "/api/v1/lake/query",
            "/api/v1/compaction/analyze",
        ] {
            let r = classify("POST", path, b"{}").unwrap();
            assert!(!r.is_write(), "{path} must be a read");
        }
        for path in [
            "/api/v1/edge/sync",
            "/api/v1/robotics/mcap",
            "/api/v1/robotics/video/ingest",
            "/api/v1/robotics/spatial/ingest",
            "/api/v1/training/per/priorities",
            "/api/v1/compaction/record",
            "/api/v1/admin/backup",
        ] {
            let r = classify("POST", path, b"{}").unwrap();
            assert!(r.is_write(), "{path} must be a write");
        }
    }

    #[test]
    fn edge_sync_mode_selects_the_class() {
        let manifest = classify(
            "POST",
            "/api/v1/edge/sync",
            br#"{"mode":"manifest","chunk_hashes":[]}"#,
        )
        .unwrap();
        assert_eq!(
            manifest.class,
            RouteClass::ScatterMerge(Merger::EdgeSyncManifest)
        );
        assert!(!manifest.is_write());
        let push_bodies: [&[u8]; 3] = [br#"{"mode":"push"}"#, b"{}", b"not json"];
        for body in push_bodies {
            let push = classify("POST", "/api/v1/edge/sync", body).unwrap();
            assert_eq!(push.class, RouteClass::SplitByKey(Splitter::EdgeSyncPush));
            assert!(push.is_write());
        }
    }

    /// Every route of the generated route index under a declared family has a class, so no
    /// documented route falls back to an undeclared rule.
    #[test]
    fn every_documented_family_route_is_classified() {
        let doc = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("docs")
            .join("interfaces")
            .join("http-rest-api.md");
        let text = std::fs::read_to_string(&doc).expect("read the HTTP route index");
        let start = text.find("<!-- routes:start -->").expect("routes:start marker");
        let end = text.find("<!-- routes:end -->").expect("routes:end marker");
        let mut checked = 0usize;
        for line in text[start..end].lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() < 4 {
                continue;
            }
            let (Some(method), Some(path)) = (
                cells[1].strip_prefix('`').and_then(|c| c.strip_suffix('`')),
                cells[2].strip_prefix('`').and_then(|c| c.strip_suffix('`')),
            ) else {
                continue;
            };
            if !FAMILY_PREFIXES
                .iter()
                .any(|p| path == *p || path.starts_with(&format!("{p}/")))
            {
                continue;
            }
            let pattern = path
                .split('/')
                .map(|seg| if seg.starts_with('{') { "{id}" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            if DEDICATED_ROUTES
                .iter()
                .any(|(m, p)| *m == method && *p == pattern)
            {
                continue;
            }
            let concrete = path
                .split('/')
                .map(|seg| if seg.starts_with('{') { "x" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            assert!(
                classify(method, &concrete, b"{}").is_some(),
                "documented route {method} {path} has no routing class"
            );
            checked += 1;
        }
        assert!(
            checked >= 70,
            "only {checked} family routes were found in the route index"
        );
    }

    #[test]
    fn body_field_keys_and_labels() {
        let v = json::parse(r#"{"edge":{"trace_id":" abc "},"trace_id":"top"}"#).unwrap();
        assert_eq!(
            first_body_string(&v, &["edge.trace_id", "trace_id"]).as_deref(),
            Some("abc")
        );
        let v = json::parse(r#"{"edge":{},"trace_id":"top"}"#).unwrap();
        assert_eq!(
            first_body_string(&v, &["edge.trace_id", "trace_id"]).as_deref(),
            Some("top")
        );
        let v = json::parse(r#"{"rig_id":"","track_id":"cam0"}"#).unwrap();
        assert_eq!(
            first_body_string(&v, &["rig_id", "track_id"]).as_deref(),
            Some("cam0")
        );
        assert_eq!(first_body_string(&v, &["missing"]), None);
        assert_eq!(key_field_label(&["edge.trace_id", "trace_id"]), "trace_id");
        assert_eq!(key_field_label(&["rig_id", "track_id"]), "track_id");
    }

    #[test]
    fn edge_sync_push_sends_each_item_to_exactly_one_shard() {
        let body = json::parse(
            r#"{"mode":"push","device":"d1",
                "chunks":[{"hash":"AA"},{"hash":"bb"},{"hash":"aa"}],
                "spans":[{"trace_id":"t1","span_id":"1"},{"trace_id":"t2","span_id":"2"},{"trace_id":"t1","span_id":"3"}],
                "memories":[{"user_id":"u1","id":"m1"},{"id":"m2"}]}"#,
        )
        .unwrap();
        let span_key = |sp: &JsonValue| sp.get("trace_id").and_then(|v| v.as_str()).unwrap().to_string();
        let route = |key: &str| -> Option<u32> {
            Some(match key {
                "aa" | "t1" | "default" => 0,
                _ => 1,
            })
        };
        let parts = split_edge_sync_push(&body, span_key, route).unwrap();
        assert_eq!(parts.len(), 2);
        let p0 = &parts[&0];
        let p1 = &parts[&1];
        for p in [p0, p1] {
            assert_eq!(p.get("mode").and_then(|v| v.as_str()), Some("push"));
            assert_eq!(p.get("device").and_then(|v| v.as_str()), Some("d1"));
        }
        let ids = |p: &JsonValue, kind: &str, field: &str| -> Vec<String> {
            p.get(kind)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .map(|i| i.get(field).and_then(|v| v.as_str()).unwrap().to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        // Both spellings of chunk `aa` reach the same shard, in input order.
        assert_eq!(ids(p0, "chunks", "hash"), vec!["AA", "aa"]);
        assert_eq!(ids(p1, "chunks", "hash"), vec!["bb"]);
        assert_eq!(ids(p0, "spans", "span_id"), vec!["1", "3"]);
        assert_eq!(ids(p1, "spans", "span_id"), vec!["2"]);
        // The memory of user `u1` routes by that user's key (shard 1 here); a memory without a
        // user routes by `default`.
        assert_eq!(ids(p1, "memories", "id"), vec!["m1"]);
        assert_eq!(ids(p0, "memories", "id"), vec!["m2"]);

        let bad = json::parse(r#"{"mode":"push","chunks":[{"data_b64":"AA=="}]}"#).unwrap();
        assert_eq!(
            split_edge_sync_push(&bad, span_key, route).unwrap_err(),
            "chunk entry missing required 'hash' string"
        );
        let empty = json::parse(r#"{"mode":"push"}"#).unwrap();
        assert!(split_edge_sync_push(&empty, span_key, route).unwrap().is_empty());
    }

    #[test]
    fn edge_sync_merges_match_the_single_node_shape() {
        let a = json::parse(
            r#"{"ok":true,"ingested_spans":2,"ingested_memories":1,"ingested_chunks":1,"deduped_chunks":1}"#,
        )
        .unwrap();
        let b = json::parse(r#"{"ok":true,"ingested_spans":1,"ingested_chunks":1}"#).unwrap();
        let merged = merge_edge_sync_push(&[a, b]);
        assert_eq!(
            merged.to_canonical_string(),
            r#"{"deduped_chunks":1,"ingested_chunks":2,"ingested_memories":1,"ingested_spans":3,"ok":true}"#
        );

        let request = json::parse(r#"{"mode":"manifest","chunk_hashes":["CC","aa","bb","aa"]}"#).unwrap();
        let s0 = json::parse(
            r#"{"present_chunk_hashes":["aa"],"missing_chunk_hashes":["cc","bb","aa"],"cloud_spans":[{"span_id":"1"}]}"#,
        )
        .unwrap();
        let s1 = json::parse(
            r#"{"present_chunk_hashes":["cc"],"missing_chunk_hashes":["aa","bb","aa"],"cloud_spans":[{"span_id":"2"}]}"#,
        )
        .unwrap();
        let m = merge_edge_sync_manifest(&request, &[s0, s1]);
        let strs = |k: &str| -> Vec<String> {
            m.get(k)
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(strs("present_chunk_hashes"), vec!["cc", "aa", "aa"]);
        assert_eq!(strs("missing_chunk_hashes"), vec!["bb"]);
        assert_eq!(
            m.get("cloud_spans").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(2)
        );
        assert!(m.get("cloud_memories").is_none());

        let many: Vec<JsonValue> = (0..2)
            .map(|_| {
                let rows: Vec<String> = (0..400).map(|i| format!(r#"{{"i":{i}}}"#)).collect();
                json::parse(&format!(r#"{{"cloud_memories":[{}]}}"#, rows.join(","))).unwrap()
            })
            .collect();
        let m = merge_edge_sync_manifest(&request, &many);
        assert_eq!(
            m.get("cloud_memories").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(EDGE_SYNC_MANIFEST_ROW_LIMIT)
        );
    }

    #[test]
    fn node_local_response_reports_every_shard_in_order() {
        let (code, body) = node_local_response(&[
            NodeLocalResult {
                shard_id: 1,
                status: 200,
                body: br#"{"ok":1}"#.to_vec(),
            },
            NodeLocalResult {
                shard_id: 0,
                status: 201,
                body: b"plain".to_vec(),
            },
        ]);
        assert_eq!(code, 201);
        assert_eq!(
            body.to_canonical_string(),
            r#"{"route_class":"node_local_admin","shards":[{"body":"plain","shard_id":0,"status":201},{"body":{"ok":1},"shard_id":1,"status":200}],"shards_ok":2,"total_shards":2}"#
        );
        let (code, body) = node_local_response(&[
            NodeLocalResult {
                shard_id: 0,
                status: 200,
                body: b"{}".to_vec(),
            },
            NodeLocalResult {
                shard_id: 1,
                status: 502,
                body: b"connection refused".to_vec(),
            },
        ]);
        assert_eq!(code, 502);
        assert_eq!(body.get("shards_ok").and_then(|v| v.as_i64()), Some(1));
        let (code, _) = node_local_response(&[]);
        assert_eq!(code, 200);
    }

    #[test]
    fn refused_body_names_the_route_and_reason() {
        let b = refused_body("POST", "/api/v1/merkle/bm25", BM25_REASON);
        let v = json::parse(&b).unwrap();
        let msg = v.get("error").and_then(|x| x.as_str()).unwrap();
        assert!(msg.starts_with("POST /api/v1/merkle/bm25 is not served by a coordinator"));
        assert!(msg.contains("corpus-wide term statistics"));
        assert_eq!(v.get("route_class").and_then(|x| x.as_str()), Some("refused"));
    }

    #[test]
    fn stream_source_post_classification_depends_on_json_enabled_false() {
        let oversized_false = format!(
            r#"{{"enabled":false,"padding":"{}"}}"#,
            "a".repeat(1024 * 1024 + 64)
        );
        for body in [
            b"{}".as_slice(),
            br#"{"source_id":"s1"}"#.as_slice(),
            br#"{"source_id":"s1","enabled":true}"#.as_slice(),
            br#"{"source_id":"s1","enabled":null}"#.as_slice(),
            br#"{"source_id":"s1","enabled":"false"}"#.as_slice(),
            b"{enabled: false}".as_slice(),
            b"false".as_slice(),
            oversized_false.as_bytes(),
        ] {
            let r = classify("POST", "/api/v1/streaming/sources", body).unwrap();
            assert_eq!(r.access, Access::Write, "POST sources must be a write");
            match r.class {
                RouteClass::Refused {
                    reason,
                    single_shard_ok,
                } => {
                    assert!(single_shard_ok, "single-shard coordinators still accept POST sources");
                    assert!(
                        reason.contains("each shard would run its own consumer")
                            && reason.contains("/v1/traces"),
                        "unexpected refusal reason: {reason}"
                    );
                }
                other => panic!(
                    "expected Refused for body {}, got {other:?}",
                    String::from_utf8_lossy(&body[..body.len().min(64)])
                ),
            }
        }

        let paused = classify(
            "POST",
            "/api/v1/streaming/sources",
            br#"{"source_id":"s1","enabled":false}"#,
        )
        .unwrap();
        assert_eq!(paused.class, RouteClass::Reference);
        assert_eq!(paused.access, Access::Write);

        for (method, path, expected_access) in [
            ("GET", "/api/v1/streaming/sources", Access::Read),
            ("HEAD", "/api/v1/streaming/sources", Access::Read),
            ("DELETE", "/api/v1/streaming/sources/s1", Access::Write),
        ] {
            let r = classify(method, path, b"").unwrap();
            assert_eq!(r.class.name(), "per_shard_catalog", "{method} {path}");
            assert_eq!(r.access, expected_access, "{method} {path}");
        }
    }
}
