//! Shared helpers for Multi-Raft snapshot catch-up tests.
//!
//! After compacting the active quorum node(s) and BEFORE calling `set_partitioned(false)` on a
//! lagging follower `F`, tests call [`wait_leader_snapshot_ready_for_follower`] so any in-flight
//! pre-compaction `AppendEntries` RPC to `F` has cleared and the leader has transitioned `F` onto
//! the post-compaction `InstallSnapshot` path.
#![allow(dead_code)]

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::MultiRaftClusterNode;
use trajectdb::cluster::raft::RaftRole;

/// Format full snapshot-catchup diagnostics on timeout: follower's `snapshot_index`,
/// `commit_index`, `last_applied`, and `log_len`, together with each active node's role and
/// `snapshot_send_blocked_reason`.
pub fn format_snapshot_catchup_diag(
    nodes: &[Arc<MultiRaftClusterNode>],
    active_indices: &[usize],
    shard_id: u32,
    follower: &MultiRaftClusterNode,
) -> String {
    let f_diag = match follower.shard_status(shard_id) {
        Ok(st) => format!(
            "follower(node={} snapshot_index={} commit_index={} last_applied={} log_len={} install_blocked={:?})",
            st.node_id,
            st.snapshot_index,
            st.commit_index,
            st.last_applied,
            st.log_len,
            st.snapshot_install_blocked_reason,
        ),
        Err(e) => format!("follower(node={} status_err={e})", follower.node_id()),
    };
    let leaders_diag: Vec<String> = active_indices
        .iter()
        .map(|&i| match nodes[i].shard_status(shard_id) {
            Ok(st) => format!(
                "active(node={} role={:?} term={} snapshot_index={} commit_index={} last_applied={} log_len={} snapshot_send_blocked_reason={:?} active_features={:?})",
                st.node_id,
                st.role,
                st.current_term,
                st.snapshot_index,
                st.commit_index,
                st.last_applied,
                st.log_len,
                st.snapshot_send_blocked_reason,
                st.active_features,
            ),
            Err(e) => format!("active(node={} status_err={e})", nodes[i].node_id()),
        })
        .collect();
    format!("{f_diag}; {}", leaders_diag.join("; "))
}

/// Wait after compacting active leader(s) and BEFORE unpartitioning `follower` until an active
/// leader's `snapshot_send_blocked_reason` names `follower`'s peer id. This confirms any
/// pre-compaction `AppendEntries` RPC to `follower` has already completed/failed while `follower`
/// was partitioned, so unpartitioning triggers `InstallSnapshot` deterministically.
///
/// If a newly elected leader already has an active replicated-entry feature (e.g.
/// `non_finite_float_v1` / `span_parts_v1`) and has never received a reply from the partitioned
/// `follower`, `next_peer_rpc` holds `follower` on an empty `capability_probe` before reaching
/// `build_install_snapshot`, so `snapshot_send_blocked_reason` remains `None` while `follower` is
/// partitioned. In that state the leader has never built a log-entry `AppendEntries` for
/// `follower`; we wait briefly for any prior leader's in-flight RPCs to drain while partitioned
/// and then return.
pub fn wait_leader_snapshot_ready_for_follower(
    nodes: &[Arc<MultiRaftClusterNode>],
    active_indices: &[usize],
    shard_id: u32,
    follower: &MultiRaftClusterNode,
    timeout: Duration,
) {
    let follower_id = follower.node_id();
    let needle = format!("peer {follower_id}");
    let deadline = Instant::now() + timeout;
    let mut cap_probe_only_since: Option<Instant> = None;
    while Instant::now() < deadline {
        let mut blocked_ready = false;
        let mut cap_probe_only = false;
        for &i in active_indices {
            // Re-compact in every round so if leadership changed after initial compaction, the new
            // leader also compacts and transitions the partitioned follower onto InstallSnapshot.
            // No-op when nothing new has been applied since the previous snapshot.
            let _ = nodes[i].force_compact_snapshot(shard_id);
            let Ok(st) = nodes[i].shard_status(shard_id) else {
                continue;
            };
            if st.role != RaftRole::Leader {
                continue;
            }
            if st
                .snapshot_send_blocked_reason
                .as_deref()
                .is_some_and(|r| r.contains(&needle))
            {
                blocked_ready = true;
                break;
            }
            let unheard_by_leader = nodes[i]
                .shard_group(shard_id)
                .is_some_and(|g| !g.peer_apply_levels().contains_key(&follower_id));
            if st.snapshot_index > 0
                && st.log_len == 0
                && !st.active_features.is_empty()
                && unheard_by_leader
            {
                cap_probe_only = true;
            }
        }
        if blocked_ready {
            return;
        }
        if cap_probe_only {
            let started = cap_probe_only_since.get_or_insert_with(Instant::now);
            if started.elapsed() >= Duration::from_millis(300) {
                return;
            }
        } else {
            cap_probe_only_since = None;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let diag = format_snapshot_catchup_diag(nodes, active_indices, shard_id, follower);
    panic!(
        "timed out waiting for shard {shard_id} leader snapshot_send_blocked_reason to name {needle}: {diag}"
    );
}

/// Wait for `follower` to install a snapshot at or past `min_snap_idx` (and reach `min_applied`),
/// panicking on timeout with follower `snapshot_index`, `commit_index`, `last_applied`, `log_len`,
/// and leader `snapshot_send_blocked_reason`.
#[allow(clippy::too_many_arguments)]
pub fn wait_follower_snapshot_installed(
    nodes: &[Arc<MultiRaftClusterNode>],
    active_indices: &[usize],
    shard_id: u32,
    follower: &MultiRaftClusterNode,
    min_snap_idx: u64,
    min_applied: u64,
    timeout: Duration,
    desc: &str,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if follower
            .shard_status(shard_id)
            .is_ok_and(|st| st.snapshot_index >= min_snap_idx && st.last_applied >= min_applied)
        {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let diag = format_snapshot_catchup_diag(nodes, active_indices, shard_id, follower);
    panic!(
        "timed out waiting for {desc} (expected snapshot_index>={min_snap_idx}, last_applied>={min_applied}): {diag}"
    );
}
