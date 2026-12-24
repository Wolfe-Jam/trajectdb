//! Live Networked Multi-Node mTLS Raft Consensus Control Plane.
//!
//! Runs a production Raft cluster over real TCP / TLS 1.3 / mTLS (`rustls`) sockets with:
//! - CRC32C-verified binary framed RPCs (`RequestVote`, `AppendEntries`, `InstallSnapshot`, `ClientPropose`, `Status`)
//! - Independent per-peer async replication threads (a slow/partitioned peer NEVER delays healthy heartbeats!)
//! - Leader §5.4.2 no-op on election + Leader Check-Quorum lease step-down (no stale split-brain leader!)
//! - Strict term-verified `propose_and_wait` (NEVER falsely acknowledges an entry overwritten by a higher term!)
//! - Replicated `ClusterCatalogStateMachine` + snapshot validation BEFORE `handle_install_snapshot`
//! - Automatic leader forwarding on follower `propose_and_wait(...)` calls

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cluster::raft::{
    encode_lossless_u64_json, AppendEntriesReq, AppendEntriesResp, InstallSnapshotReq,
    InstallSnapshotResp, RaftLogEntry, RaftNode, RaftRole, RaftStateSnapshot, RequestVoteReq,
    RequestVoteResp,
};
use crate::cluster::sharding::ConsistentHashRing;
use crate::codec::json::{self, JsonValue};
use crate::crypto::crc32c::crc32c;
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::error::{DbError, Result};

const FRAME_MAGIC: &[u8; 4] = b"TRFT";
const MAX_FRAME_BYTES: usize = 96 * 1024 * 1024;
const LEADER_NOOP_CMD: &[u8] = br#"{"op":"noop"}"#;

const MSG_REQUEST_VOTE_REQ: u8 = 1;
const MSG_REQUEST_VOTE_RESP: u8 = 2;
const MSG_APPEND_ENTRIES_REQ: u8 = 3;
const MSG_APPEND_ENTRIES_RESP: u8 = 4;
const MSG_INSTALL_SNAPSHOT_REQ: u8 = 5;
const MSG_INSTALL_SNAPSHOT_RESP: u8 = 6;
const MSG_CLIENT_PROPOSE_REQ: u8 = 7;
const MSG_CLIENT_PROPOSE_RESP: u8 = 8;
const MSG_STATUS_REQ: u8 = 9;
const MSG_STATUS_RESP: u8 = 10;

/// Authoritative cluster metadata command replicated through Raft consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterCatalogCommand {
    RegisterShard {
        shard_id: u32,
        endpoints: Vec<String>,
    },
    PromoteReplica {
        shard_id: u32,
        new_primary: String,
    },
    RemoveShard {
        shard_id: u32,
    },
    UpdateEpochFence {
        resource: String,
        epoch: u64,
        owner: String,
    },
    SetMetadata {
        key: String,
        value: String,
    },
    Noop,
}

impl ClusterCatalogCommand {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        match self {
            Self::RegisterShard {
                shard_id,
                endpoints,
            } => {
                m.insert("op".into(), JsonValue::String("register_shard".into()));
                m.insert("shard_id".into(), JsonValue::Int(*shard_id as i64));
                m.insert(
                    "endpoints".into(),
                    JsonValue::Array(endpoints.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            Self::PromoteReplica {
                shard_id,
                new_primary,
            } => {
                m.insert("op".into(), JsonValue::String("promote_replica".into()));
                m.insert("shard_id".into(), JsonValue::Int(*shard_id as i64));
                m.insert("new_primary".into(), JsonValue::String(new_primary.clone()));
            }
            Self::RemoveShard { shard_id } => {
                m.insert("op".into(), JsonValue::String("remove_shard".into()));
                m.insert("shard_id".into(), JsonValue::Int(*shard_id as i64));
            }
            Self::UpdateEpochFence {
                resource,
                epoch,
                owner,
            } => {
                m.insert("op".into(), JsonValue::String("update_fence".into()));
                m.insert("resource".into(), JsonValue::String(resource.clone()));
                m.insert("epoch".into(), JsonValue::Int(*epoch as i64));
                m.insert("owner".into(), JsonValue::String(owner.clone()));
            }
            Self::SetMetadata { key, value } => {
                m.insert("op".into(), JsonValue::String("set_meta".into()));
                m.insert("key".into(), JsonValue::String(key.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            Self::Noop => {
                m.insert("op".into(), JsonValue::String("noop".into()));
            }
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::InvalidArgument("non-utf8 catalog command".into()))?;
        let v = json::parse(s)?;
        let op = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("missing catalog op".into()))?;
        match op {
            "noop" => Ok(Self::Noop),
            "register_shard" => {
                let shard_id = v
                    .get("shard_id")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing shard_id".into()))?
                    as u32;
                let endpoints = v
                    .get("endpoints")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|e| e.as_str().map(|s| s.to_string()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                Ok(Self::RegisterShard {
                    shard_id,
                    endpoints,
                })
            }
            "promote_replica" => {
                let shard_id = v
                    .get("shard_id")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing shard_id".into()))?
                    as u32;
                let new_primary = v
                    .get("new_primary")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("missing new_primary".into()))?
                    .to_string();
                Ok(Self::PromoteReplica {
                    shard_id,
                    new_primary,
                })
            }
            "remove_shard" => {
                let shard_id = v
                    .get("shard_id")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing shard_id".into()))?
                    as u32;
                Ok(Self::RemoveShard { shard_id })
            }
            "update_fence" => {
                let resource = v
                    .get("resource")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("missing resource".into()))?
                    .to_string();
                let epoch = v
                    .get("epoch")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing epoch".into()))?;
                let owner = v
                    .get("owner")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(Self::UpdateEpochFence {
                    resource,
                    epoch,
                    owner,
                })
            }
            "set_meta" => {
                let key = v
                    .get("key")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("missing key".into()))?
                    .to_string();
                let value = v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(Self::SetMetadata { key, value })
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown catalog command op '{other}'"
            ))),
        }
    }
}

/// Deterministic Raft-replicated cluster topology & fencing state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterCatalogStateMachine {
    pub epoch: u64,
    pub shards: BTreeMap<u32, Vec<String>>,
    pub fences: BTreeMap<String, (u64, String)>,
    pub metadata: BTreeMap<String, String>,
}

impl ClusterCatalogStateMachine {
    pub fn apply_bytes(&mut self, bytes: &[u8]) {
        if let Ok(cmd) = ClusterCatalogCommand::from_bytes(bytes) {
            self.apply(&cmd);
        }
    }

    pub fn apply(&mut self, cmd: &ClusterCatalogCommand) {
        if matches!(cmd, ClusterCatalogCommand::Noop) {
            return;
        }
        self.epoch = self.epoch.saturating_add(1);
        match cmd {
            ClusterCatalogCommand::RegisterShard {
                shard_id,
                endpoints,
            } => {
                if !endpoints.is_empty() {
                    self.shards.insert(*shard_id, endpoints.clone());
                }
            }
            ClusterCatalogCommand::PromoteReplica {
                shard_id,
                new_primary,
            } => {
                let entry = self.shards.entry(*shard_id).or_default();
                entry.retain(|e| e != new_primary);
                entry.insert(0, new_primary.clone());
            }
            ClusterCatalogCommand::RemoveShard { shard_id } => {
                self.shards.remove(shard_id);
            }
            ClusterCatalogCommand::UpdateEpochFence {
                resource,
                epoch,
                owner,
            } => {
                // Strictly monotonic fencing token check!
                let cur = self.fences.get(resource).map(|(e, _)| *e).unwrap_or(0);
                if *epoch > cur {
                    self.fences
                        .insert(resource.clone(), (*epoch, owner.clone()));
                }
            }
            ClusterCatalogCommand::SetMetadata { key, value } => {
                self.metadata.insert(key.clone(), value.clone());
            }
            ClusterCatalogCommand::Noop => {}
        }
    }

    /// Build a live `ConsistentHashRing` directly from Raft-committed shard topology.
    pub fn to_hash_ring(&self) -> ConsistentHashRing {
        let mut ring = ConsistentHashRing::new(128);
        for (&sid, eps) in &self.shards {
            if !eps.is_empty() {
                ring.add_shard(sid, eps.clone());
            }
        }
        ring
    }

    /// The control-plane `/propose` reply: `ok` and the committed catalog `epoch`, written as a
    /// JSON integer through `i64::MAX` and as a decimal string above it, so it never turns
    /// negative (`TRA-65`).
    pub fn proposal_json(epoch: u64) -> JsonValue {
        JsonValue::Object(BTreeMap::from([
            ("ok".to_string(), JsonValue::Bool(true)),
            ("epoch".to_string(), encode_lossless_u64_json(epoch)),
        ]))
    }

    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("epoch".into(), JsonValue::Int(self.epoch as i64));
        let mut sh = BTreeMap::new();
        for (sid, eps) in &self.shards {
            sh.insert(
                sid.to_string(),
                JsonValue::Array(eps.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        m.insert("shards".into(), JsonValue::Object(sh));
        let mut fn_map = BTreeMap::new();
        for (res, (ep, owner)) in &self.fences {
            let mut fm = BTreeMap::new();
            fm.insert("epoch".into(), JsonValue::Int(*ep as i64));
            fm.insert("owner".into(), JsonValue::String(owner.clone()));
            fn_map.insert(res.clone(), JsonValue::Object(fm));
        }
        m.insert("fences".into(), JsonValue::Object(fn_map));
        let mut md = BTreeMap::new();
        for (k, v) in &self.metadata {
            md.insert(k.clone(), JsonValue::String(v.clone()));
        }
        m.insert("metadata".into(), JsonValue::Object(md));
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-utf8 catalog snapshot".into()))?;
        let v = json::parse(s)?;
        let epoch = v
            .get("epoch")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("catalog snapshot missing epoch".into()))?;
        let mut sm = Self {
            epoch,
            shards: BTreeMap::new(),
            fences: BTreeMap::new(),
            metadata: BTreeMap::new(),
        };
        if let Some(JsonValue::Object(sh)) = v.get("shards") {
            for (k, val) in sh {
                if let Ok(sid) = k.parse::<u32>()
                    && let Some(arr) = val.as_array()
                {
                    let eps: Vec<String> = arr
                        .iter()
                        .filter_map(|e| e.as_str().map(|s| s.to_string()))
                        .collect();
                    sm.shards.insert(sid, eps);
                }
            }
        }
        if let Some(JsonValue::Object(fm)) = v.get("fences") {
            for (k, val) in fm {
                let ep = val.get("epoch").and_then(|x| x.as_u64()).unwrap_or(0);
                let owner = val
                    .get("owner")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                sm.fences.insert(k.clone(), (ep, owner));
            }
        }
        if let Some(JsonValue::Object(md)) = v.get("metadata") {
            for (k, val) in md {
                if let Some(st) = val.as_str() {
                    sm.metadata.insert(k.clone(), st.to_string());
                }
            }
        }
        Ok(sm)
    }
}

/// Configuration for a live networked Raft control-plane node.
#[derive(Clone)]
pub struct RaftNetConfig {
    pub node_id: u64,
    pub bind_addr: String,
    /// Map of `peer_node_id -> "host:port"` for all OTHER nodes in the cluster.
    pub peers: HashMap<u64, String>,
    pub persist_dir: Option<PathBuf>,
    /// Optional server TLS 1.3 / mTLS config for accepting authenticated peer & client RPCs.
    pub tls_server: Option<TlsServerConfig>,
    /// Optional client TLS 1.3 / mTLS config for dialing peers.
    pub tls_client: Option<TlsClientConfig>,
    /// SNI / certificate DNS or IP server name verified when dialing peers over TLS (default `"localhost"`).
    pub tls_server_name: String,
    /// When true (recommended in production mTLS), incoming Raft peer RPCs (`RequestVote`,
    /// `AppendEntries`, `InstallSnapshot`) must present a client certificate whose exact
    /// non-wildcard SAN matches the claimed peer node ID's expected identity.
    pub verify_peer_identity: bool,
    /// Explicit mapping of `peer_node_id -> expected exact X.509 SAN` (e.g. `1 -> "trajectdb-raft-0..."`).
    /// When `verify_peer_identity` is true and an ID is absent from this map, the peer's hostname
    /// from `peers[&id]` is used automatically.
    pub peer_cert_identities: HashMap<u64, String>,
    /// Heartbeat interval (default 40ms).
    pub heartbeat_ms: u64,
    /// Base election timeout (default 180ms + per-node jitter).
    pub election_timeout_ms: u64,
    /// Auto-compact Raft log into a snapshot once uncompacted log reaches this entry count.
    pub snapshot_threshold: usize,
}

impl RaftNetConfig {
    pub fn new(node_id: u64, bind_addr: impl Into<String>, peers: HashMap<u64, String>) -> Self {
        Self {
            node_id,
            bind_addr: bind_addr.into(),
            peers,
            persist_dir: None,
            tls_server: None,
            tls_client: None,
            tls_server_name: "localhost".into(),
            verify_peer_identity: false,
            peer_cert_identities: HashMap::new(),
            heartbeat_ms: 40,
            election_timeout_ms: 180,
            snapshot_threshold: 128,
        }
    }
}

struct RaftRuntime {
    node: RaftNode,
    catalog: ClusterCatalogStateMachine,
    /// Exact `(index -> term)` history of applied entries so `propose_and_wait` NEVER falsely
    /// acknowledges an entry that was overwritten by a higher term after a partition!
    applied_terms: BTreeMap<u64, u64>,
    /// Most recent successful same-term peer RPC timestamp (for Leader Check-Quorum & lease!).
    peer_last_ack: HashMap<u64, Instant>,
    /// Most recent term for which a `RequestVote` was dispatched to each peer.
    vote_sent_term: HashMap<u64, u64>,
    /// Index of the current-term §5.4.2 no-op appended on `on_became_leader` (must apply before serving quorum reads!).
    leader_noop_index: u64,
    has_received_leader_rpc: bool,
    became_leader_at: Instant,
    last_leader_contact: Instant,
    election_deadline: Instant,
    jitter_nonce: u64,
}

impl RaftRuntime {
    fn reset_election_deadline(&mut self, base_ms: u64) {
        self.jitter_nonce = self
            .jitter_nonce
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ self.node.node_id);
        let spread = base_ms.max(80);
        let jitter = (self.jitter_nonce >> 33) % spread;
        let now = Instant::now();
        self.election_deadline = now + Duration::from_millis(base_ms + jitter);
    }

    fn record_leader_rpc(&mut self, base_ms: u64) {
        self.has_received_leader_rpc = true;
        self.last_leader_contact = Instant::now();
        self.reset_election_deadline(base_ms);
    }

    fn on_became_leader(&mut self) {
        self.became_leader_at = Instant::now();
        self.peer_last_ack.clear();
        // Raft §5.4.2: immediately append a current-term no-op entry so any uncommitted entries
        // from prior terms are committed before serving quorum-checked reads!
        if let Ok(noop_idx) = self.node.propose(LEADER_NOOP_CMD.to_vec()) {
            self.leader_noop_index = noop_idx;
        } else {
            // Fail closed on disk error during no-op append so leader never serves stale quorum reads!
            self.leader_noop_index = u64::MAX;
        }
    }

    /// Strict Raft §6.4 lease window: ALWAYS strictly shorter than minimum follower election timeout
    /// (`0.8 * election_timeout_ms`, leaving 20% clock-drift margin) so a partitioned old leader
    /// can NEVER overlap a newly elected leader!
    fn lease_window(election_timeout_ms: u64) -> Duration {
        let ms = ((election_timeout_ms.saturating_mul(8)) / 10).max(20);
        Duration::from_millis(ms)
    }

    /// Strict quorum-verified lease check for linearizable catalog reads:
    /// - Leader MUST have applied its current-term §5.4.2 no-op AND received majority peer acks
    ///   within `lease_window` (< min follower election timeout) — NO post-election grace bypass!
    /// - Follower MUST have heard from its leader within `lease_window`.
    fn has_fresh_quorum(&self, election_timeout_ms: u64) -> bool {
        if self.node.peers.is_empty() {
            return self.node.role == RaftRole::Leader
                && self.node.last_applied >= self.leader_noop_index;
        }
        let now = Instant::now();
        let window = Self::lease_window(election_timeout_ms);
        match self.node.role {
            RaftRole::Leader => {
                if self.node.last_applied < self.leader_noop_index {
                    return false;
                }
                let recent_peers = self
                    .peer_last_ack
                    .values()
                    .filter(|&&t| now.duration_since(t) <= window)
                    .count();
                recent_peers + 1 >= self.node.quorum()
            }
            RaftRole::Follower => {
                self.has_received_leader_rpc
                    && self.node.leader_id.is_some()
                    && now.duration_since(self.last_leader_contact) <= window
            }
            RaftRole::Candidate => false,
        }
    }

    /// Leader check-quorum step-down predicate: allows one `election_timeout_ms` after election
    /// to complete the initial heartbeat round, then requires majority acks within `lease_window`.
    fn leader_quorum_expired(&self, election_timeout_ms: u64) -> bool {
        if self.node.role != RaftRole::Leader || self.node.peers.is_empty() {
            return false;
        }
        let now = Instant::now();
        let init_grace = Duration::from_millis(election_timeout_ms.max(40));
        if now.duration_since(self.became_leader_at) <= init_grace {
            return false;
        }
        let window = Self::lease_window(election_timeout_ms);
        let recent_peers = self
            .peer_last_ack
            .values()
            .filter(|&&t| now.duration_since(t) <= window)
            .count();
        recent_peers + 1 < self.node.quorum()
    }

    fn apply_committed_and_maybe_compact(&mut self, snapshot_threshold: usize) {
        let entries = self.node.drain_committed();
        for e in entries {
            self.applied_terms.insert(e.index, e.term);
            self.catalog.apply_bytes(&e.command);
        }
        // Keep applied_terms bounded to recent 8192 indices while always preserving snapshot_index
        while self.applied_terms.len() > 8192 {
            let Some(&oldest) = self.applied_terms.keys().next() else {
                break;
            };
            if oldest == self.node.snapshot_index {
                break;
            }
            self.applied_terms.remove(&oldest);
        }
        if snapshot_threshold > 0
            && self.node.log.len() >= snapshot_threshold
            && self.node.last_applied > self.node.snapshot_index
        {
            let snap_bytes = self.catalog.to_snapshot_bytes();
            let _ = self.node.compact_log(self.node.last_applied, snap_bytes);
        }
    }
}

enum PeerRpc {
    Vote(RequestVoteReq),
    Append(AppendEntriesReq),
    Snapshot(InstallSnapshotReq),
}

/// Live multi-threaded networked Raft node communicating over TCP or native TLS 1.3 / mTLS.
pub struct NetworkedRaftNode {
    pub node_id: u64,
    pub addr: String,
    peers: HashMap<u64, String>,
    tls_client: Option<TlsClientConfig>,
    tls_server_name: String,
    verify_peer_identity: bool,
    peer_cert_identities: HashMap<u64, String>,
    runtime: Arc<Mutex<RaftRuntime>>,
    commit_cv: Arc<Condvar>,
    peer_wake_cv: Arc<Condvar>,
    peer_wake_lock: Arc<Mutex<u64>>,
    shutdown: Arc<AtomicBool>,
    #[cfg(test)]
    test_inject_accept_errors: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    test_accept_errors_seen: Arc<std::sync::atomic::AtomicUsize>,
    election_timeout_ms: u64,
    snapshot_threshold: usize,
    joins: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl NetworkedRaftNode {
    /// Start listening on `cfg.bind_addr` (upgrading connections with `cfg.tls_server` if set)
    /// and spawn independent per-peer replication threads + non-blocking election/check-quorum timer.
    pub fn spawn(cfg: RaftNetConfig) -> Result<Arc<Self>> {
        let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot bind --raft-bind {}: {e}", cfg.bind_addr),
            )
        })?;
        let local_addr = listener.local_addr()?.to_string();
        listener.set_nonblocking(true)?;

        let peer_ids: Vec<u64> = cfg.peers.keys().copied().collect();
        let raft_node = RaftNode::new(cfg.node_id, peer_ids, cfg.persist_dir.clone())?;
        let mut applied_terms = BTreeMap::new();
        let catalog = if raft_node.snapshot_index > 0 && !raft_node.snapshot_data.is_empty() {
            applied_terms.insert(raft_node.snapshot_index, raft_node.snapshot_term);
            ClusterCatalogStateMachine::from_snapshot_bytes(&raft_node.snapshot_data)?
        } else {
            ClusterCatalogStateMachine::default()
        };
        let now = Instant::now();
        let mut rt = RaftRuntime {
            node: raft_node,
            catalog,
            applied_terms,
            peer_last_ack: HashMap::new(),
            vote_sent_term: HashMap::new(),
            leader_noop_index: 0,
            has_received_leader_rpc: false,
            became_leader_at: now,
            last_leader_contact: now,
            election_deadline: now,
            jitter_nonce: cfg.node_id.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1),
        };
        rt.reset_election_deadline(cfg.election_timeout_ms);

        let shared = Arc::new(Self {
            node_id: cfg.node_id,
            addr: local_addr,
            peers: cfg.peers.clone(),
            tls_client: cfg.tls_client.clone(),
            tls_server_name: cfg.tls_server_name.clone(),
            verify_peer_identity: cfg.verify_peer_identity,
            peer_cert_identities: cfg.peer_cert_identities.clone(),
            runtime: Arc::new(Mutex::new(rt)),
            commit_cv: Arc::new(Condvar::new()),
            peer_wake_cv: Arc::new(Condvar::new()),
            peer_wake_lock: Arc::new(Mutex::new(0)),
            shutdown: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            test_inject_accept_errors: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            test_accept_errors_seen: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            election_timeout_ms: cfg.election_timeout_ms,
            snapshot_threshold: cfg.snapshot_threshold,
            joins: Mutex::new(Vec::new()),
        });

        // 1. Bounded RPC listener & worker thread pool
        let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(128);
        let rx = Arc::new(Mutex::new(rx));
        let mut joins = Vec::new();
        for _ in 0..8 {
            let rx_w = rx.clone();
            let me = shared.clone();
            let tls_s = cfg.tls_server.clone();
            let snap_thresh = cfg.snapshot_threshold;
            joins.push(thread::spawn(move || loop {
                let stream = {
                    let Ok(g) = rx_w.lock() else {
                        break;
                    };
                    g.recv()
                };
                match stream {
                    Ok(s) => {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let deadline = Instant::now() + Duration::from_millis(1500);
                            let _ = s.set_read_timeout(Some(Duration::from_millis(1500)));
                            let _ = s.set_write_timeout(Some(Duration::from_millis(1500)));
                            let transport = match &tls_s {
                                Some(tcfg) => match tcfg.accept_with_deadline(s, deadline) {
                                    Ok(ts) => ts,
                                    Err(_) => return,
                                },
                                None => MaybeTlsStream::Plain(s),
                            };
                            me.handle_incoming_rpc(transport, snap_thresh);
                        }));
                    }
                    Err(_) => break,
                }
            }));
        }

        let sd_accept = shared.shutdown.clone();
        let node_id_accept = shared.node_id;
        #[cfg(test)]
        let inject_accept_errors = shared.test_inject_accept_errors.clone();
        #[cfg(test)]
        let accept_errors_seen = shared.test_accept_errors_seen.clone();
        joins.push(thread::spawn(move || {
            const ACCEPT_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);
            const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(20);
            let mut last_err_log: Option<Instant> = None;
            let mut suppressed_err_logs: u64 = 0;
            while !sd_accept.load(Ordering::SeqCst) {
                #[cfg(test)]
                let inject_err = {
                    let mut injected = false;
                    loop {
                        let cur = inject_accept_errors.load(Ordering::SeqCst);
                        if cur == 0 {
                            break;
                        }
                        if inject_accept_errors
                            .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            injected = true;
                            break;
                        }
                    }
                    injected
                };
                #[cfg(test)]
                let accept_res = if inject_err {
                    Err(std::io::Error::other("injected transient accept error"))
                } else {
                    listener.accept()
                };
                #[cfg(not(test))]
                let accept_res = listener.accept();
                match accept_res {
                    Ok((stream, _)) => {
                        if sd_accept.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = tx.try_send(stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        if sd_accept.load(Ordering::SeqCst) {
                            break;
                        }
                        #[cfg(test)]
                        accept_errors_seen.fetch_add(1, Ordering::SeqCst);
                        let now = Instant::now();
                        if last_err_log
                            .is_none_or(|prev| now.duration_since(prev) >= ACCEPT_ERR_LOG_INTERVAL)
                        {
                            if suppressed_err_logs > 0 {
                                eprintln!(
                                    "[trajectdb-raft-net] node {node_id_accept} listener accept error (backing off 20ms; {suppressed_err_logs} suppressed): {e}"
                                );
                                suppressed_err_logs = 0;
                            } else {
                                eprintln!(
                                    "[trajectdb-raft-net] node {node_id_accept} listener accept error (backing off 20ms): {e}"
                                );
                            }
                            last_err_log = Some(now);
                        } else {
                            suppressed_err_logs = suppressed_err_logs.saturating_add(1);
                        }
                        thread::sleep(ACCEPT_ERR_BACKOFF);
                    }
                }
            }
            drop(tx);
        }));

        // 2. Independent per-peer replication & vote worker threads (ZERO head-of-line blocking!)
        let hb_dur = Duration::from_millis(cfg.heartbeat_ms.max(15));
        for (&pid, paddr) in &cfg.peers {
            let me_p = shared.clone();
            let peer_addr = paddr.clone();
            let snap_thresh = cfg.snapshot_threshold;
            joins.push(thread::spawn(move || {
                let mut last_wake_seq = 0u64;
                while !me_p.shutdown.load(Ordering::SeqCst) {
                    let maybe_rpc: Option<PeerRpc> = {
                        let Ok(mut rt) = me_p.runtime.lock() else {
                            break;
                        };
                        match rt.node.role {
                            RaftRole::Leader => {
                                if let Some(snap) = rt.node.build_install_snapshot(pid) {
                                    Some(PeerRpc::Snapshot(snap))
                                } else {
                                    rt.node.build_append_entries(pid).map(PeerRpc::Append)
                                }
                            }
                            RaftRole::Candidate => {
                                let cur_term = rt.node.current_term;
                                let already_sent =
                                    rt.vote_sent_term.get(&pid).copied().unwrap_or(0) == cur_term;
                                if !already_sent && cur_term > 0 {
                                    rt.vote_sent_term.insert(pid, cur_term);
                                    Some(PeerRpc::Vote(RequestVoteReq {
                                        term: cur_term,
                                        candidate_id: rt.node.node_id,
                                        last_log_index: rt.node.last_log_index(),
                                        last_log_term: rt.node.last_log_term(),
                                    }))
                                } else {
                                    None
                                }
                            }
                            RaftRole::Follower => None,
                        }
                    };

                    if let Some(rpc) = maybe_rpc {
                        match rpc {
                            PeerRpc::Vote(req) => {
                                if let Ok(resp) = me_p.send_request_vote(&peer_addr, &req)
                                    && let Ok(mut rt) = me_p.runtime.lock()
                                {
                                    let prev_role = rt.node.role;
                                    if let Ok(won) = rt.node.handle_vote_response(pid, &resp)
                                        && won
                                        && prev_role != RaftRole::Leader
                                    {
                                        rt.on_became_leader();
                                        drop(rt);
                                        me_p.wake_peers();
                                        me_p.commit_cv.notify_all();
                                    }
                                }
                            }
                            PeerRpc::Append(req) => {
                                let req_term = req.term;
                                let sent_at = Instant::now();
                                if let Ok(resp) = me_p.send_append_entries(&peer_addr, &req)
                                    && let Ok(mut rt) = me_p.runtime.lock()
                                {
                                    let prev_applied = rt.node.last_applied;
                                    let prev_role = rt.node.role;
                                    if rt.node.role == RaftRole::Leader
                                        && rt.node.current_term == req_term
                                        && resp.term == req_term
                                    {
                                        rt.peer_last_ack
                                            .entry(pid)
                                            .and_modify(|prev| *prev = (*prev).max(sent_at))
                                            .or_insert(sent_at);
                                    }
                                    let _ = rt.node.handle_append_response(pid, &resp);
                                    rt.apply_committed_and_maybe_compact(snap_thresh);
                                    if rt.node.last_applied > prev_applied
                                        || rt.node.role != prev_role
                                    {
                                        me_p.commit_cv.notify_all();
                                    }
                                }
                            }
                            PeerRpc::Snapshot(req) => {
                                let req_term = req.term;
                                let last_inc = req.last_included_index;
                                let sent_at = Instant::now();
                                if let Ok(resp) = me_p.send_install_snapshot(&peer_addr, &req)
                                    && let Ok(mut rt) = me_p.runtime.lock()
                                {
                                    let prev_applied = rt.node.last_applied;
                                    let prev_role = rt.node.role;
                                    if rt.node.role == RaftRole::Leader
                                        && rt.node.current_term == req_term
                                        && resp.term == req_term
                                    {
                                        rt.peer_last_ack
                                            .entry(pid)
                                            .and_modify(|prev| *prev = (*prev).max(sent_at))
                                            .or_insert(sent_at);
                                    }
                                    let _ = rt.node.handle_install_snapshot_response(
                                        pid, &resp, last_inc,
                                    );
                                    rt.apply_committed_and_maybe_compact(snap_thresh);
                                    if rt.node.last_applied > prev_applied
                                        || rt.node.role != prev_role
                                    {
                                        me_p.commit_cv.notify_all();
                                    }
                                }
                            }
                        }
                    }

                    // Sleep until next heartbeat interval OR explicit proposal/election wake!
                    if let Ok(g) = me_p.peer_wake_lock.lock() {
                        if *g != last_wake_seq {
                            last_wake_seq = *g;
                        } else if let Ok((g2, _)) = me_p.peer_wake_cv.wait_timeout(g, hb_dur) {
                            last_wake_seq = *g2;
                        }
                    }
                }
            }));
        }

        // 3. Pure non-blocking election timeout & Leader Check-Quorum timer thread (ZERO network I/O!)
        let me_timer = shared.clone();
        joins.push(thread::spawn(move || {
            while !me_timer.shutdown.load(Ordering::SeqCst) {
                let mut should_wake_peers = false;
                let mut should_notify_commit = false;
                {
                    let Ok(mut rt) = me_timer.runtime.lock() else {
                        break;
                    };
                    let now = Instant::now();
                    match rt.node.role {
                        RaftRole::Leader => {
                            // Leader Check-Quorum: step down cleanly if majority quorum lost!
                            if rt.leader_quorum_expired(me_timer.election_timeout_ms) {
                                rt.node.step_down_quorum_lost();
                                rt.has_received_leader_rpc = false;
                                rt.reset_election_deadline(me_timer.election_timeout_ms);
                                should_notify_commit = true;
                            }
                        }
                        RaftRole::Follower | RaftRole::Candidate => {
                            if now >= rt.election_deadline {
                                rt.reset_election_deadline(me_timer.election_timeout_ms);
                                if rt.node.start_election().is_ok() {
                                    if rt.node.role == RaftRole::Leader {
                                        rt.on_became_leader();
                                        rt.apply_committed_and_maybe_compact(
                                            me_timer.snapshot_threshold,
                                        );
                                        should_notify_commit = true;
                                    } else {
                                        should_wake_peers = true;
                                    }
                                }
                            }
                        }
                    }
                }
                if should_wake_peers {
                    me_timer.wake_peers();
                }
                if should_notify_commit {
                    me_timer.commit_cv.notify_all();
                }
                thread::sleep(Duration::from_millis(15));
            }
        }));

        if let Ok(mut g) = shared.joins.lock() {
            *g = joins;
        }
        Ok(shared)
    }

    fn wake_peers(&self) {
        if let Ok(mut g) = self.peer_wake_lock.lock() {
            *g = g.wrapping_add(1);
            self.peer_wake_cv.notify_all();
        }
    }

    /// Gracefully shut down listener, RPC workers, per-peer threads, and timer thread.
    pub fn stop(&self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            let _ = TcpStream::connect(&self.addr);
            self.wake_peers();
            self.commit_cv.notify_all();
            if let Ok(mut g) = self.joins.lock() {
                for j in g.drain(..) {
                    let _ = j.join();
                }
            }
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    #[cfg(test)]
    pub(crate) fn inject_accept_errors(&self, count: usize) {
        self.test_inject_accept_errors.store(count, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn accept_errors_seen(&self) -> usize {
        self.test_accept_errors_seen.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> Result<RaftStateSnapshot> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(rt.node.snapshot())
    }

    /// Returns `true` iff this node currently holds a fresh Raft quorum lease (leader hearing from
    /// a majority OR follower hearing from the leader within the check-quorum lease window).
    pub fn has_fresh_quorum(&self) -> bool {
        self.runtime
            .lock()
            .map(|rt| rt.has_fresh_quorum(self.election_timeout_ms))
            .unwrap_or(false)
    }

    pub fn catalog(&self) -> Result<ClusterCatalogStateMachine> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(rt.catalog.clone())
    }

    /// Quorum-guarded catalog read: fails closed if this control-plane node lost quorum contact!
    pub fn catalog_quorum_checked(&self) -> Result<ClusterCatalogStateMachine> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !rt.has_fresh_quorum(self.election_timeout_ms) {
            return Err(DbError::Storage(
                "Raft control-plane node lost quorum lease; refusing stale topology read".into(),
            ));
        }
        Ok(rt.catalog.clone())
    }

    pub fn catalog_epoch(&self) -> u64 {
        self.runtime.lock().map(|rt| rt.catalog.epoch).unwrap_or(0)
    }

    /// Force an immediate local snapshot compaction at `last_applied` (useful for tests & ops).
    pub fn force_compact_snapshot(&self) -> Result<u64> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        rt.apply_committed_and_maybe_compact(0);
        if rt.node.last_applied > rt.node.snapshot_index {
            let snap_bytes = rt.catalog.to_snapshot_bytes();
            let target = rt.node.last_applied;
            rt.node.compact_log(target, snap_bytes)?;
            return Ok(target);
        }
        Ok(rt.node.snapshot_index)
    }

    /// Propose a `ClusterCatalogCommand` into Raft consensus and wait until committed & applied
    /// with STRICT term verification (NEVER falsely acknowledges an overwritten entry!).
    pub fn propose_and_wait(
        &self,
        cmd: &ClusterCatalogCommand,
        timeout: Duration,
    ) -> Result<u64> {
        self.propose_raw_and_wait(cmd.to_bytes(), timeout)
    }

    pub fn propose_raw_and_wait(&self, command: Vec<u8>, timeout: Duration) -> Result<u64> {
        let deadline = Instant::now() + timeout;
        let mut last_forward_err: Option<String> = None;
        loop {
            if Instant::now() >= deadline {
                let extra = last_forward_err
                    .map(|e| format!(" (last error: {e})"))
                    .unwrap_or_default();
                return Err(DbError::Storage(format!(
                    "Raft propose timed out waiting for leader/quorum{extra}"
                )));
            }
            let (proposed_idx, proposed_term, leader_addr_opt) = {
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if rt.node.role == RaftRole::Leader {
                    let idx = rt.node.propose(command.clone())?;
                    let term = rt.node.current_term;
                    if rt.node.quorum() == 1 {
                        rt.apply_committed_and_maybe_compact(self.snapshot_threshold);
                        self.commit_cv.notify_all();
                        return Ok(idx);
                    }
                    (Some(idx), term, None)
                } else {
                    let laddr = rt
                        .node
                        .leader_id
                        .and_then(|lid| self.peers.get(&lid).cloned());
                    (None, 0, laddr)
                }
            };

            if let Some(target_idx) = proposed_idx {
                self.wake_peers();
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                loop {
                    // P0-1 safety: ALWAYS verify the applied term at `target_idx` equals `proposed_term`!
                    if rt.node.last_applied >= target_idx {
                        let applied_term_matches =
                            rt.applied_terms.get(&target_idx).copied() == Some(proposed_term)
                                || rt.node.term_at(target_idx) == proposed_term;
                        if applied_term_matches {
                            return Ok(target_idx);
                        }
                        return Err(DbError::Storage(format!(
                            "Raft proposal at index {target_idx} (term {proposed_term}) was overwritten by a higher term"
                        )));
                    }
                    if rt.node.role != RaftRole::Leader || rt.node.current_term != proposed_term {
                        return Err(DbError::Storage(
                            "Raft leader stepped down before proposal committed".into(),
                        ));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(DbError::Storage(
                            "Raft proposal timed out waiting for quorum commit".into(),
                        ));
                    }
                    let wait = (deadline - now).min(Duration::from_millis(25));
                    let (guard, _) = self
                        .commit_cv
                        .wait_timeout(rt, wait)
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    rt = guard;
                }
            }

            if let Some(leader_addr) = leader_addr_opt {
                match self.send_client_propose(&leader_addr, &command) {
                    Ok(resp) if resp.committed => return Ok(resp.index),
                    Ok(resp) => {
                        if resp.error.is_some() {
                            last_forward_err = resp.error;
                        }
                    }
                    Err(e) => {
                        last_forward_err = Some(e.to_string());
                    }
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// Cryptographically bind a claimed Raft peer `sender_id` to the peer roster AND (when mTLS
    /// peer identity verification or explicit `peer_cert_identities` is enabled) to an exact
    /// non-wildcard X.509 SubjectAltName on the authenticated client certificate.
    fn verify_peer_rpc_sender(&self, stream: &MaybeTlsStream, sender_id: u64) -> bool {
        let Some(peer_addr) = self.peers.get(&sender_id) else {
            return false;
        };
        let explicit_san = self.peer_cert_identities.get(&sender_id);
        if !self.verify_peer_identity && explicit_san.is_none() {
            return true;
        }
        if !stream.is_tls() {
            return false;
        }
        let expected_san = explicit_san.map(|s| s.as_str()).unwrap_or_else(|| {
            peer_addr
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']))
                .unwrap_or(peer_addr.as_str())
        });
        stream.peer_has_exact_identity(expected_san)
    }

    /// Verify that an incoming `MSG_CLIENT_PROPOSE_REQ` or `MSG_STATUS_REQ` caller holds a leaf
    /// certificate matching one of the configured Raft voting peers (rejecting coordinator-only or
    /// wildcard certs even when signed by the Raft CA!).
    fn verify_any_known_raft_peer(&self, stream: &MaybeTlsStream) -> bool {
        if !self.verify_peer_identity && self.peer_cert_identities.is_empty() {
            return true;
        }
        if !stream.is_tls() {
            return false;
        }
        self.peers
            .keys()
            .any(|&pid| self.verify_peer_rpc_sender(stream, pid))
    }

    fn handle_incoming_rpc(&self, mut stream: MaybeTlsStream, snapshot_threshold: usize) {
        let Ok((msg_type, payload)) = read_frame(&mut stream) else {
            return;
        };
        match msg_type {
            MSG_REQUEST_VOTE_REQ => {
                let Ok(req) = decode_request_vote_req(&payload) else {
                    return;
                };
                if !self.verify_peer_rpc_sender(&stream, req.candidate_id) {
                    return;
                }
                let resp = {
                    let Ok(mut rt) = self.runtime.lock() else {
                        return;
                    };
                    let res = rt.node.handle_request_vote(&req);
                    if let Ok(ref r) = res
                        && r.vote_granted
                    {
                        rt.reset_election_deadline(self.election_timeout_ms);
                    }
                    res
                };
                if let Ok(r) = resp {
                    let _ = write_frame(
                        &mut stream,
                        MSG_REQUEST_VOTE_RESP,
                        &encode_request_vote_resp(&r),
                    );
                }
            }
            MSG_APPEND_ENTRIES_REQ => {
                let Ok(req) = decode_append_entries_req(&payload) else {
                    return;
                };
                if !self.verify_peer_rpc_sender(&stream, req.leader_id) {
                    return;
                }
                let resp = {
                    let Ok(mut rt) = self.runtime.lock() else {
                        return;
                    };
                    let res = rt.node.handle_append_entries(&req);
                    if let Ok(ref _r) = res
                        && req.term >= rt.node.current_term
                    {
                        rt.record_leader_rpc(self.election_timeout_ms);
                        let prev_applied = rt.node.last_applied;
                        rt.apply_committed_and_maybe_compact(snapshot_threshold);
                        if rt.node.last_applied > prev_applied {
                            self.commit_cv.notify_all();
                        }
                    }
                    res
                };
                if let Ok(r) = resp {
                    let _ = write_frame(
                        &mut stream,
                        MSG_APPEND_ENTRIES_RESP,
                        &encode_append_entries_resp(&r),
                    );
                }
            }
            MSG_INSTALL_SNAPSHOT_REQ => {
                let Ok(req) = decode_install_snapshot_req(&payload) else {
                    return;
                };
                if !self.verify_peer_rpc_sender(&stream, req.leader_id) {
                    return;
                }
                // Validate snapshot state-machine bytes BEFORE mutating Raft snapshot_index / last_applied!
                let parsed_catalog = match ClusterCatalogStateMachine::from_snapshot_bytes(&req.data) {
                    Ok(c) => c,
                    Err(_) => {
                        let cur_term = self
                            .runtime
                            .lock()
                            .map(|rt| rt.node.current_term)
                            .unwrap_or(0);
                        let _ = write_frame(
                            &mut stream,
                            MSG_INSTALL_SNAPSHOT_RESP,
                            &encode_install_snapshot_resp(&InstallSnapshotResp {
                                term: cur_term,
                                success: false,
                            }),
                        );
                        return;
                    }
                };
                let resp = {
                    let Ok(mut rt) = self.runtime.lock() else {
                        return;
                    };
                    let prev_snap = rt.node.snapshot_index;
                    let res = rt.node.handle_install_snapshot(&req);
                    if let Ok(ref r) = res
                        && req.term >= rt.node.current_term
                    {
                        rt.record_leader_rpc(self.election_timeout_ms);
                        if r.success && rt.node.snapshot_index > prev_snap {
                            let (si, st) = (rt.node.snapshot_index, rt.node.snapshot_term);
                            rt.catalog = parsed_catalog;
                            rt.applied_terms.insert(si, st);
                            rt.apply_committed_and_maybe_compact(snapshot_threshold);
                            self.commit_cv.notify_all();
                        }
                    }
                    res
                };
                if let Ok(r) = resp {
                    let _ = write_frame(
                        &mut stream,
                        MSG_INSTALL_SNAPSHOT_RESP,
                        &encode_install_snapshot_resp(&r),
                    );
                }
            }
            MSG_CLIENT_PROPOSE_REQ => {
                if !self.verify_any_known_raft_peer(&stream) {
                    return;
                }
                let is_leader = self
                    .runtime
                    .lock()
                    .map(|rt| rt.node.role == RaftRole::Leader)
                    .unwrap_or(false);
                let wire = if !is_leader {
                    ClientProposeResp {
                        committed: false,
                        index: 0,
                        error: Some("node is not current Raft leader".into()),
                    }
                } else {
                    match self.propose_raw_and_wait(payload, Duration::from_secs(3)) {
                        Ok(idx) => ClientProposeResp {
                            committed: true,
                            index: idx,
                            error: None,
                        },
                        Err(e) => ClientProposeResp {
                            committed: false,
                            index: 0,
                            error: Some(e.to_string()),
                        },
                    }
                };
                let _ = write_frame(
                    &mut stream,
                    MSG_CLIENT_PROPOSE_RESP,
                    &encode_client_propose_resp(&wire),
                );
            }
            MSG_STATUS_REQ => {
                if !self.verify_any_known_raft_peer(&stream) {
                    return;
                }
                if let Ok(rt) = self.runtime.lock() {
                    let mut obj = rt.node.snapshot().to_json();
                    if let JsonValue::Object(ref mut m) = obj {
                        m.insert(
                            "catalog_epoch".into(),
                            JsonValue::Int(rt.catalog.epoch as i64),
                        );
                    }
                    let _ = write_frame(
                        &mut stream,
                        MSG_STATUS_RESP,
                        obj.to_canonical_string().as_bytes(),
                    );
                }
            }
            _ => {}
        }
    }

    fn dial_peer(&self, peer_addr: &str) -> Result<MaybeTlsStream> {
        let addrs: Vec<SocketAddr> = peer_addr
            .to_socket_addrs()
            .map_err(|e| {
                DbError::InvalidArgument(format!("failed to resolve peer addr '{peer_addr}': {e}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "DNS resolution returned no addresses for peer '{peer_addr}'"
            )));
        }
        let mut tcp_opt = None;
        let mut last_err = None;
        for sa in addrs {
            match TcpStream::connect_timeout(&sa, Duration::from_millis(350)) {
                Ok(s) => {
                    tcp_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp_opt.ok_or_else(|| {
            DbError::Io(last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "peer connect timed out")
            }))
        })?;
        let deadline = Instant::now() + Duration::from_millis(700);
        tcp.set_read_timeout(Some(Duration::from_millis(500)))?;
        tcp.set_write_timeout(Some(Duration::from_millis(500)))?;
        if let Some(ref cfg) = self.tls_client {
            // Use the peer's exact DNS hostname as TLS SNI when dialing DNS names (e.g. Kubernetes
            // headless StatefulSet pods), falling back to `self.tls_server_name` for literal IPs.
            let peer_host = peer_addr
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']))
                .unwrap_or(peer_addr);
            let sni = if peer_host.parse::<std::net::IpAddr>().is_ok() || peer_host.is_empty() {
                self.tls_server_name.as_str()
            } else {
                peer_host
            };
            cfg.connect_with_deadline(sni, tcp, deadline)
        } else {
            Ok(MaybeTlsStream::Plain(tcp))
        }
    }

    fn send_request_vote(&self, peer_addr: &str, req: &RequestVoteReq) -> Result<RequestVoteResp> {
        let mut s = self.dial_peer(peer_addr)?;
        write_frame(&mut s, MSG_REQUEST_VOTE_REQ, &encode_request_vote_req(req))?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_REQUEST_VOTE_RESP {
            return Err(DbError::Http("unexpected RequestVote response type".into()));
        }
        decode_request_vote_resp(&body)
    }

    fn send_append_entries(
        &self,
        peer_addr: &str,
        req: &AppendEntriesReq,
    ) -> Result<AppendEntriesResp> {
        let mut s = self.dial_peer(peer_addr)?;
        write_frame(&mut s, MSG_APPEND_ENTRIES_REQ, &encode_append_entries_req(req))?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_APPEND_ENTRIES_RESP {
            return Err(DbError::Http("unexpected AppendEntries response type".into()));
        }
        decode_append_entries_resp(&body)
    }

    fn send_install_snapshot(
        &self,
        peer_addr: &str,
        req: &InstallSnapshotReq,
    ) -> Result<InstallSnapshotResp> {
        let mut s = self.dial_peer(peer_addr)?;
        write_frame(
            &mut s,
            MSG_INSTALL_SNAPSHOT_REQ,
            &encode_install_snapshot_req(req),
        )?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_INSTALL_SNAPSHOT_RESP {
            return Err(DbError::Http(
                "unexpected InstallSnapshot response type".into(),
            ));
        }
        decode_install_snapshot_resp(&body)
    }

    fn send_client_propose(&self, peer_addr: &str, cmd: &[u8]) -> Result<ClientProposeResp> {
        let mut s = self.dial_peer(peer_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(4)))?;
        write_frame(&mut s, MSG_CLIENT_PROPOSE_REQ, cmd)?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_CLIENT_PROPOSE_RESP {
            return Err(DbError::Http(
                "unexpected ClientPropose response type".into(),
            ));
        }
        decode_client_propose_resp(&body)
    }
}

impl Drop for NetworkedRaftNode {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Helper counter for deterministic test metrics.
pub static RAFT_RPC_COUNTER: AtomicU64 = AtomicU64::new(0);

// ── Binary CRC32C-verified Wire Framing ────────────────────────────────────────────────────────────

fn write_frame(stream: &mut MaybeTlsStream, msg_type: u8, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(DbError::InvalidArgument("Raft RPC frame exceeds 16 MiB".into()));
    }
    let mut header_and_body = Vec::with_capacity(5 + payload.len());
    header_and_body.push(msg_type);
    header_and_body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    header_and_body.extend_from_slice(payload);
    let checksum = crc32c(&header_and_body);

    let mut frame = Vec::with_capacity(4 + header_and_body.len() + 4);
    frame.extend_from_slice(FRAME_MAGIC);
    frame.extend_from_slice(&header_and_body);
    frame.extend_from_slice(&checksum.to_le_bytes());
    stream.write_all(&frame)?;
    stream.flush()?;
    RAFT_RPC_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn read_frame(stream: &mut MaybeTlsStream) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr)?;
    if &hdr[0..4] != FRAME_MAGIC {
        return Err(DbError::Corruption("bad Raft RPC magic".into()));
    }
    let msg_type = hdr[4];
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(DbError::Corruption("Raft RPC frame exceeds 16 MiB".into()));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut body)?;
    }
    let mut crc_buf = [0u8; 4];
    stream.read_exact(&mut crc_buf)?;
    let expected_crc = u32::from_le_bytes(crc_buf);

    let mut verify_buf = Vec::with_capacity(5 + len);
    verify_buf.extend_from_slice(&hdr[4..9]);
    verify_buf.extend_from_slice(&body);
    if crc32c(&verify_buf) != expected_crc {
        return Err(DbError::Corruption("Raft RPC CRC32C mismatch".into()));
    }
    Ok((msg_type, body))
}

struct ClientProposeResp {
    committed: bool,
    index: u64,
    error: Option<String>,
}

fn encode_request_vote_req(r: &RequestVoteReq) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.extend_from_slice(&r.candidate_id.to_le_bytes());
    b.extend_from_slice(&r.last_log_index.to_le_bytes());
    b.extend_from_slice(&r.last_log_term.to_le_bytes());
    b
}

fn decode_request_vote_req(b: &[u8]) -> Result<RequestVoteReq> {
    if b.len() != 32 {
        return Err(DbError::Corruption("bad RequestVoteReq length".into()));
    }
    Ok(RequestVoteReq {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        candidate_id: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        last_log_index: u64::from_le_bytes(b[16..24].try_into().unwrap()),
        last_log_term: u64::from_le_bytes(b[24..32].try_into().unwrap()),
    })
}

fn encode_request_vote_resp(r: &RequestVoteResp) -> Vec<u8> {
    let mut b = Vec::with_capacity(9);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.push(u8::from(r.vote_granted));
    b
}

fn decode_request_vote_resp(b: &[u8]) -> Result<RequestVoteResp> {
    if b.len() != 9 {
        return Err(DbError::Corruption("bad RequestVoteResp length".into()));
    }
    Ok(RequestVoteResp {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        vote_granted: b[8] != 0,
    })
}

fn encode_append_entries_req(r: &AppendEntriesReq) -> Vec<u8> {
    let mut b = Vec::with_capacity(44);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.extend_from_slice(&r.leader_id.to_le_bytes());
    b.extend_from_slice(&r.prev_log_index.to_le_bytes());
    b.extend_from_slice(&r.prev_log_term.to_le_bytes());
    b.extend_from_slice(&r.leader_commit.to_le_bytes());
    b.extend_from_slice(&(r.entries.len() as u32).to_le_bytes());
    for e in &r.entries {
        b.extend_from_slice(&e.index.to_le_bytes());
        b.extend_from_slice(&e.term.to_le_bytes());
        b.extend_from_slice(&(e.command.len() as u32).to_le_bytes());
        b.extend_from_slice(&e.command);
    }
    b
}

fn decode_append_entries_req(b: &[u8]) -> Result<AppendEntriesReq> {
    if b.len() < 44 {
        return Err(DbError::Corruption("short AppendEntriesReq".into()));
    }
    let term = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let leader_id = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let prev_log_index = u64::from_le_bytes(b[16..24].try_into().unwrap());
    let prev_log_term = u64::from_le_bytes(b[24..32].try_into().unwrap());
    let leader_commit = u64::from_le_bytes(b[32..40].try_into().unwrap());
    let count = u32::from_le_bytes(b[40..44].try_into().unwrap()) as usize;
    let mut pos = 44usize;
    let mut entries = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        if pos + 20 > b.len() {
            return Err(DbError::Corruption(
                "truncated AppendEntries entry header".into(),
            ));
        }
        let index = u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap());
        let eterm = u64::from_le_bytes(b[pos + 8..pos + 16].try_into().unwrap());
        let clen = u32::from_le_bytes(b[pos + 16..pos + 20].try_into().unwrap()) as usize;
        pos += 20;
        if pos + clen > b.len() {
            return Err(DbError::Corruption("truncated AppendEntries command".into()));
        }
        entries.push(RaftLogEntry {
            index,
            term: eterm,
            command: b[pos..pos + clen].to_vec(),
        });
        pos += clen;
    }
    Ok(AppendEntriesReq {
        term,
        leader_id,
        prev_log_index,
        prev_log_term,
        entries,
        leader_commit,
    })
}

fn encode_append_entries_resp(r: &AppendEntriesResp) -> Vec<u8> {
    let mut b = Vec::with_capacity(17);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.push(u8::from(r.success));
    b.extend_from_slice(&r.match_index.to_le_bytes());
    b
}

fn decode_append_entries_resp(b: &[u8]) -> Result<AppendEntriesResp> {
    if b.len() != 17 {
        return Err(DbError::Corruption("bad AppendEntriesResp length".into()));
    }
    Ok(AppendEntriesResp {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        success: b[8] != 0,
        match_index: u64::from_le_bytes(b[9..17].try_into().unwrap()),
    })
}

fn encode_install_snapshot_req(r: &InstallSnapshotReq) -> Vec<u8> {
    let mut b = Vec::with_capacity(36 + r.data.len());
    b.extend_from_slice(&r.term.to_le_bytes());
    b.extend_from_slice(&r.leader_id.to_le_bytes());
    b.extend_from_slice(&r.last_included_index.to_le_bytes());
    b.extend_from_slice(&r.last_included_term.to_le_bytes());
    b.extend_from_slice(&(r.data.len() as u32).to_le_bytes());
    b.extend_from_slice(&r.data);
    b
}

fn decode_install_snapshot_req(b: &[u8]) -> Result<InstallSnapshotReq> {
    if b.len() < 36 {
        return Err(DbError::Corruption("short InstallSnapshotReq".into()));
    }
    let term = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let leader_id = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let last_included_index = u64::from_le_bytes(b[16..24].try_into().unwrap());
    let last_included_term = u64::from_le_bytes(b[24..32].try_into().unwrap());
    let dlen = u32::from_le_bytes(b[32..36].try_into().unwrap()) as usize;
    if 36 + dlen != b.len() {
        return Err(DbError::Corruption(
            "InstallSnapshotReq data length mismatch".into(),
        ));
    }
    Ok(InstallSnapshotReq {
        term,
        leader_id,
        last_included_index,
        last_included_term,
        data: b[36..36 + dlen].to_vec(),
    })
}

fn encode_install_snapshot_resp(r: &InstallSnapshotResp) -> Vec<u8> {
    let mut b = Vec::with_capacity(9);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.push(u8::from(r.success));
    b
}

fn decode_install_snapshot_resp(b: &[u8]) -> Result<InstallSnapshotResp> {
    if b.len() != 9 {
        return Err(DbError::Corruption("bad InstallSnapshotResp length".into()));
    }
    Ok(InstallSnapshotResp {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        success: b[8] != 0,
    })
}

fn encode_client_propose_resp(r: &ClientProposeResp) -> Vec<u8> {
    let err_bytes = r.error.as_deref().unwrap_or("").as_bytes();
    let mut b = Vec::with_capacity(13 + err_bytes.len());
    b.push(u8::from(r.committed));
    b.extend_from_slice(&r.index.to_le_bytes());
    b.extend_from_slice(&(err_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(err_bytes);
    b
}

fn decode_client_propose_resp(b: &[u8]) -> Result<ClientProposeResp> {
    if b.len() < 13 {
        return Err(DbError::Corruption("short ClientProposeResp".into()));
    }
    let committed = b[0] != 0;
    let index = u64::from_le_bytes(b[1..9].try_into().unwrap());
    let elen = u32::from_le_bytes(b[9..13].try_into().unwrap()) as usize;
    if 13 + elen != b.len() {
        return Err(DbError::Corruption(
            "ClientProposeResp error length mismatch".into(),
        ));
    }
    let error = if elen == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(&b[13..13 + elen]).to_string())
    };
    Ok(ClientProposeResp {
        committed,
        index,
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::raft::{MAX_RAFT_TERM, MAX_RAFT_TERM_JUMP, TERM_ADVANCE_RATE_PER_SEC};

    /// The control-plane Raft runs the same `RaftNode` handlers as Multi-Raft, so its listener
    /// applies the peer-term admission ceiling: an `AppendEntries` from a roster peer at
    /// `MAX_RAFT_TERM`, or far above the ceiling, gets no reply and leaves the term unchanged,
    /// and a small honest term step is admitted.
    #[test]
    fn control_plane_listener_applies_the_peer_term_ceiling() {
        let mut peers = HashMap::new();
        peers.insert(2u64, "127.0.0.1:1".to_string());
        let mut cfg = RaftNetConfig::new(1, "127.0.0.1:0", peers);
        // Long enough that the node does not campaign during the test.
        cfg.election_timeout_ms = 60_000;
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        let send_append = |term: u64| -> Option<AppendEntriesResp> {
            let tcp = TcpStream::connect(&node.addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut stream = MaybeTlsStream::Plain(tcp);
            let req = AppendEntriesReq {
                term,
                leader_id: 2,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: vec![],
                leader_commit: 0,
            };
            write_frame(&mut stream, MSG_APPEND_ENTRIES_REQ, &encode_append_entries_req(&req))
                .unwrap();
            let (msg_type, payload) = read_frame(&mut stream).ok()?;
            assert_eq!(msg_type, MSG_APPEND_ENTRIES_RESP);
            Some(decode_append_entries_resp(&payload).unwrap())
        };

        let term0 = node.status().unwrap().current_term;
        // The ceiling is at most 1e9 + 1e6 per second of uptime above the starting term, so
        // 1e12 above it stays refused for the first 999 seconds.
        for refused in [MAX_RAFT_TERM, term0 + 1_000_000_000_000] {
            assert!(send_append(refused).is_none(), "term {refused} must get no reply");
            assert_eq!(node.status().unwrap().current_term, term0);
        }

        // On a clock frozen 10 s after the anchor the ceiling is exactly
        // anchor + MAX_RAFT_TERM_JUMP + 10 * TERM_ADVANCE_RATE_PER_SEC. That is above the earlier
        // per-message window (current_term + MAX_RAFT_TERM_JUMP), so this checks the time-based
        // rule itself on the control-plane path.
        let anchor = {
            let mut rt = node.runtime.lock().unwrap();
            rt.node.set_term_admission_elapsed(Some(Duration::from_secs(10)));
            rt.node.admission_anchor_term()
        };
        let edge = anchor + MAX_RAFT_TERM_JUMP + 10 * TERM_ADVANCE_RATE_PER_SEC;
        assert!(edge > term0 + MAX_RAFT_TERM_JUMP);
        assert!(send_append(edge + 1).is_none(), "one above the ceiling gets no reply");
        assert_eq!(node.status().unwrap().current_term, term0);
        let resp = send_append(edge).expect("a term at the ceiling is admitted");
        assert!(resp.success);
        assert_eq!(resp.term, edge);
        assert_eq!(node.status().unwrap().current_term, edge);

        let honest = edge + 2;
        let resp = send_append(honest).expect("an honest term step is admitted");
        assert!(resp.success);
        assert_eq!(resp.term, honest);
        assert_eq!(node.status().unwrap().current_term, honest);
        node.stop();
    }

    #[test]
    fn raft_net_listener_recovers_from_accept_error_on_leader_and_follower_and_stops_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_raft_net_accept_recovery_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let free_addr = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let addrs = [free_addr(), free_addr(), free_addr()];
        let mut nodes = Vec::new();
        for i in 0..3usize {
            let nid = (i + 1) as u64;
            let mut peers = HashMap::new();
            for (j, a) in addrs.iter().enumerate() {
                if j != i {
                    peers.insert((j + 1) as u64, a.clone());
                }
            }
            let mut cfg = RaftNetConfig::new(nid, &addrs[i], peers);
            cfg.heartbeat_ms = 25;
            cfg.election_timeout_ms = 140;
            cfg.persist_dir = Some(dir.join(format!("cp_{nid}")));
            nodes.push(NetworkedRaftNode::spawn(cfg).expect("spawn raft_net node"));
        }

        // Wait for leader election and fresh quorum across all 3 nodes.
        let elect_deadline = Instant::now() + Duration::from_secs(10);
        let leader_idx = loop {
            if let Some(idx) = nodes
                .iter()
                .position(|n| n.status().is_ok_and(|st| st.role == RaftRole::Leader))
                && nodes.iter().all(|n| n.has_fresh_quorum())
            {
                break idx;
            }
            assert!(
                Instant::now() < elect_deadline,
                "control-plane raft cluster did not reach quorum"
            );
            thread::sleep(Duration::from_millis(20));
        };
        let leader_id = nodes[leader_idx].node_id;
        let follower_idx = (leader_idx + 1) % nodes.len();

        // 1. Inject a transient accept() error on the leader and verify a forwarded TCP write
        //    from a follower commits without restarting the leader.
        nodes[leader_idx].inject_accept_errors(1);
        let err_deadline = Instant::now() + Duration::from_secs(3);
        while nodes[leader_idx].accept_errors_seen() < 1 {
            assert!(
                Instant::now() < err_deadline,
                "raft_net leader accept loop did not observe injected error"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let cmd1 = ClusterCatalogCommand::RegisterShard {
            shard_id: 7,
            endpoints: vec!["http://127.0.0.1:9007".into()],
        };
        let idx1 = nodes[follower_idx]
            .propose_and_wait(&cmd1, Duration::from_secs(5))
            .expect("forwarded write over TCP after leader accept() error must commit");
        assert!(idx1 > 0);
        assert_eq!(nodes[leader_idx].status().unwrap().role, RaftRole::Leader);
        assert_eq!(nodes[leader_idx].node_id, leader_id);

        let apply1_deadline = Instant::now() + Duration::from_secs(5);
        while nodes
            .iter()
            .any(|n| !n.catalog().unwrap().shards.contains_key(&7))
        {
            assert!(
                Instant::now() < apply1_deadline,
                "shard 7 did not replicate to all raft_net nodes"
            );
            thread::sleep(Duration::from_millis(20));
        }

        // 2. Inject a transient accept() error on a follower and verify it keeps receiving
        //    subsequent replicated writes.
        nodes[follower_idx].inject_accept_errors(1);
        let ferr_deadline = Instant::now() + Duration::from_secs(3);
        while nodes[follower_idx].accept_errors_seen() < 1 {
            assert!(
                Instant::now() < ferr_deadline,
                "raft_net follower accept loop did not observe injected error"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let cmd2 = ClusterCatalogCommand::RegisterShard {
            shard_id: 8,
            endpoints: vec!["http://127.0.0.1:9008".into()],
        };
        nodes[leader_idx]
            .propose_and_wait(&cmd2, Duration::from_secs(5))
            .expect("write after follower accept() error must commit");

        let apply2_deadline = Instant::now() + Duration::from_secs(5);
        while !nodes[follower_idx]
            .catalog()
            .unwrap()
            .shards
            .contains_key(&8)
        {
            assert!(
                Instant::now() < apply2_deadline,
                "raft_net follower did not apply shard 8 after its transient accept() error"
            );
            thread::sleep(Duration::from_millis(20));
        }

        // 3. Graceful shutdown exits promptly without spinning through queued accept errors.
        for n in &nodes {
            n.inject_accept_errors(100);
        }
        let stop_start = Instant::now();
        for n in &nodes {
            n.stop();
        }
        assert!(
            stop_start.elapsed() < Duration::from_secs(3),
            "NetworkedRaftNode::stop() took too long under accept errors: {:?}",
            stop_start.elapsed()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
