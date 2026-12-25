//! Regression tests verifying that a post-manifest WAL reset failure during a custom-table
//! rewrite (such as `ReplacingMergeTree` `ALTER TABLE ... UPDATE`, `DELETE`, or compaction)
//! never rolls back `next_seq` below `flushed_through_seq`, so acknowledged follow-up `INSERT`s
//! keep winning under `FINAL` and survive reopen without a flush.

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus,
};
#[cfg(unix)]
use trajectdb::cluster::raft::RaftRole;
use trajectdb::engine::{DbConfig, TrajectDb};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            fn restore_perms_recursive(p: &Path) {
                if let Ok(md) = std::fs::metadata(p)
                    && md.is_dir()
                {
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
                    if let Ok(rd) = std::fs::read_dir(p) {
                        for ent in rd.flatten() {
                            restore_perms_recursive(&ent.path());
                        }
                    }
                }
            }
            restore_perms_recursive(&self.0);
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_wal_reset_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn query_id_v_final(db: &TrajectDb, table: &str) -> Vec<(i64, String)> {
    db.query(&format!("SELECT id, v FROM {table} FINAL ORDER BY id"))
        .unwrap()
        .rows
        .into_iter()
        .map(|r| {
            (
                r[0].as_i64().unwrap(),
                r[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[cfg(unix)]
fn set_dir_mode(dir: &Path, mode: u32) {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn assert_dir_unwritable(dir: &Path) {
    let probe = dir.join(".unwritable_probe");
    let res = std::fs::File::create(&probe);
    if res.is_ok() {
        let _ = std::fs::remove_file(&probe);
        panic!(
            "expected {} to reject new temp file creation (are tests running as root?)",
            dir.display()
        );
    }
}

/// Positive control: a healthy `ReplacingMergeTree` UPDATE followed by un-flushed INSERTs
/// preserves both the updated rows and the newer post-update rows across reopen.
#[test]
fn replacing_merge_tree_update_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query("CREATE TABLE t (id Int64, v String) ENGINE = ReplacingMergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd')")
            .unwrap();
        db.custom_tables().flush_all().unwrap();

        db.query("ALTER TABLE t UPDATE v = 'updated' WHERE id <= 3")
            .unwrap();
        db.query("INSERT INTO t VALUES (10, 'post1'), (11, 'post2'), (3, 'newer')")
            .unwrap();
        assert_eq!(
            query_id_v_final(&db, "t"),
            vec![
                (1, "updated".into()),
                (2, "updated".into()),
                (3, "newer".into()),
                (4, "d".into()),
                (10, "post1".into()),
                (11, "post2".into()),
            ]
        );
    }
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert_eq!(
        query_id_v_final(&db, "t"),
        vec![
            (1, "updated".into()),
            (2, "updated".into()),
            (3, "newer".into()),
            (4, "d".into()),
            (10, "post1".into()),
            (11, "post2".into()),
        ]
    );
}

/// Inject an `init_wal_file` failure right after `write_table_manifest` succeeds during a
/// `ReplacingMergeTree` `ALTER TABLE ... UPDATE` by making `custom_tables/` read-only while
/// `custom_tables/t/` stays writable. Subsequent acknowledged INSERTs (without a flush) must:
/// 1. receive sequences >= `flushed_through_seq`, so newer rows for updated keys win in-memory,
/// 2. survive reopen without being skipped as already flushed, and
/// 3. allow the deferred WAL reset to complete cleanly on subsequent activity.
#[cfg(unix)]
#[test]
fn replacing_merge_tree_update_failed_wal_reset_preserves_next_seq_across_reopen() {
    let g = DirGuard(temp_dir("rmt_update"));
    let ct_dir = g.0.join("custom_tables");
    let tbl_dir = ct_dir.join("t");
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query("CREATE TABLE t (id Int64, v String) ENGINE = ReplacingMergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd')")
            .unwrap();
        db.custom_tables().flush_all().unwrap();
        assert!(tbl_dir.is_dir(), "table directory must exist after flush");

        // `custom_tables/t/` remains 0755 so `.ctseg` and `manifest.json` writes succeed,
        // while `custom_tables/` is 0555 so `init_wal_file` cannot create `.t.wal.tmp.*`.
        set_dir_mode(&ct_dir, 0o555);
        assert_dir_unwritable(&ct_dir);
        let update_res = db.query("ALTER TABLE t UPDATE v = 'updated' WHERE id <= 3");
        set_dir_mode(&ct_dir, 0o755);

        // Immediately insert 3 acknowledged rows (<= k=3 updated rows), including a newer version
        // for updated key `id = 3`, with NO flush before reopen.
        db.query("INSERT INTO t VALUES (10, 'post1'), (11, 'post2'), (3, 'newer')")
            .unwrap();

        assert_eq!(
            query_id_v_final(&db, "t"),
            vec![
                (1, "updated".into()),
                (2, "updated".into()),
                (3, "newer".into()),
                (4, "d".into()),
                (10, "post1".into()),
                (11, "post2".into()),
            ],
            "newer insert for updated key must beat earlier UPDATE in memory"
        );
        assert!(
            update_res.is_ok(),
            "committed ReplacingMergeTree UPDATE should succeed even when post-manifest WAL reset fails: {update_res:?}"
        );
    }

    // Reopen without flush: every acknowledged post-update insert must survive WAL replay.
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert_eq!(
        query_id_v_final(&db, "t"),
        vec![
            (1, "updated".into()),
            (2, "updated".into()),
            (3, "newer".into()),
            (4, "d".into()),
            (10, "post1".into()),
            (11, "post2".into()),
        ],
        "acknowledged inserts after post-manifest WAL reset failure must survive reopen"
    );

    // Subsequent flush must also succeed and clear any deferred WAL reset cleanly.
    db.custom_tables().flush_all().unwrap();
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert_eq!(
        query_id_v_final(&db2, "t"),
        vec![
            (1, "updated".into()),
            (2, "updated".into()),
            (3, "newer".into()),
            (4, "d".into()),
            (10, "post1".into()),
            (11, "post2".into()),
        ]
    );
}

/// Sibling paths: `DELETE WHERE` and `OPTIMIZE TABLE ... FINAL` also commit their manifest before
/// resetting the WAL; a transient `init_wal_file` failure must not fail the committed rewrite or
/// lose subsequent acknowledged inserts across reopen.
#[cfg(unix)]
#[test]
fn delete_where_and_optimize_failed_wal_reset_preserve_followup_inserts() {
    let g = DirGuard(temp_dir("delete_opt"));
    let ct_dir = g.0.join("custom_tables");
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query("CREATE TABLE t (id Int64, v String) ENGINE = ReplacingMergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')")
            .unwrap();
        db.custom_tables().flush_all().unwrap();

        set_dir_mode(&ct_dir, 0o555);
        assert_dir_unwritable(&ct_dir);
        let del_res = db.query("ALTER TABLE t DELETE WHERE id = 1");
        set_dir_mode(&ct_dir, 0o755);
        assert!(
            del_res.is_ok(),
            "committed DELETE WHERE should succeed when post-manifest WAL reset fails: {del_res:?}"
        );

        db.query("INSERT INTO t VALUES (4, 'after_del')").unwrap();
        db.custom_tables().flush_all().unwrap();

        set_dir_mode(&ct_dir, 0o555);
        assert_dir_unwritable(&ct_dir);
        let opt_res = db.query("OPTIMIZE TABLE t FINAL");
        set_dir_mode(&ct_dir, 0o755);
        assert!(
            opt_res.is_ok(),
            "committed OPTIMIZE FINAL should succeed when post-manifest WAL reset fails: {opt_res:?}"
        );

        db.query("INSERT INTO t VALUES (5, 'after_opt')").unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert_eq!(
        query_id_v_final(&db, "t"),
        vec![
            (2, "b".into()),
            (3, "c".into()),
            (4, "after_del".into()),
            (5, "after_opt".into()),
        ]
    );
}

#[cfg(unix)]
fn peer_map_for(nodes: &[Arc<MultiRaftClusterNode>], self_id: u64) -> HashMap<u64, String> {
    nodes
        .iter()
        .filter(|n| n.node_id() != self_id)
        .map(|n| (n.node_id(), n.addr().to_string()))
        .collect()
}

#[cfg(unix)]
fn wait_for_shard_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(shard_id)
                && st.role == RaftRole::Leader
            {
                let replace = best
                    .as_ref()
                    .map(|(_, b)| st.current_term > b.current_term)
                    .unwrap_or(true);
                if replace {
                    best = Some((i, st));
                }
            }
        }
        if let Some(found) = best {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shard {shard_id} leader election"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Multi-Raft replica: a post-manifest WAL reset failure during replicated `ReplacingMergeTree`
/// `ALTER TABLE ... UPDATE` must not roll back `next_seq` or leave the replica divergent from
/// peers on follow-up replicated INSERTs and replica restart.
#[cfg(unix)]
#[test]
fn multiraft_replacing_merge_tree_update_failed_wal_reset_preserves_replica_parity() {
    let g = DirGuard(temp_dir("mr_rmt"));
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", g.0.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    let mut dbs = Vec::new();
    let mut db_dirs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db_dir = g.0.join(format!("db_n{}_s0", node.node_id()));
        let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
        node.add_shard(0, peers, db.clone(), None).unwrap();
        dbs.push(db);
        db_dirs.push(db_dir);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(12));
    let follower_idx = (leader_idx + 1) % nodes.len();

    let propose_ddl = |sql: &str| {
        let retry_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let rem = retry_deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out proposing DDL `{sql}`");
            let (cur_leader_idx, _) = wait_for_shard_leader(&nodes, 0, rem);
            let cur_leader = nodes[cur_leader_idx].shard_group(0).unwrap();
            match cur_leader
                .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            {
                Ok(Ok((idx, term, _))) => {
                    if cur_leader
                        .wait_for_commit(idx, term, 1, Duration::from_secs(6))
                        .is_ok()
                    {
                        return idx;
                    }
                }
                Ok(Err(_)) | Err(_) if Instant::now() < retry_deadline => {}
                other => panic!("propose_ddl(`{sql}`) failed: {other:?}"),
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    propose_ddl("CREATE TABLE t (id Int64, v String) ENGINE = ReplacingMergeTree ORDER BY id");
    let init_idx = propose_ddl("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd')");

    let deadline = Instant::now() + Duration::from_secs(6);
    while nodes[follower_idx].shard_status(0).unwrap().last_applied < init_idx {
        assert!(Instant::now() < deadline, "follower did not apply initial insert");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Flush follower so `custom_tables/t/` exists and memtable is empty before UPDATE.
    dbs[follower_idx].custom_tables().flush_all().unwrap();
    let follower_ct_dir = db_dirs[follower_idx].join("custom_tables");
    assert!(follower_ct_dir.join("t").is_dir());

    // Block temp-file WAL reset on the follower while keeping `custom_tables/t/` writable.
    set_dir_mode(&follower_ct_dir, 0o555);
    assert_dir_unwritable(&follower_ct_dir);
    let upd_idx = propose_ddl("ALTER TABLE t UPDATE v = 'updated' WHERE id <= 3");

    // Allow follower apply to hit the WAL reset failure, then restore permissions.
    std::thread::sleep(Duration::from_millis(300));
    set_dir_mode(&follower_ct_dir, 0o755);

    let deadline = Instant::now() + Duration::from_secs(8);
    while nodes[follower_idx].shard_status(0).unwrap().last_applied < upd_idx {
        assert!(
            Instant::now() < deadline,
            "follower did not apply committed UPDATE (status={:?})",
            nodes[follower_idx].shard_status(0).unwrap()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Propose follow-up inserts (<= k=3 rows) and wait for both replicas to apply without flushing.
    let ins_idx = propose_ddl("INSERT INTO t VALUES (10, 'post1'), (11, 'post2'), (3, 'newer')");
    let deadline = Instant::now() + Duration::from_secs(10);
    while [leader_idx, follower_idx]
        .iter()
        .any(|&i| nodes[i].shard_status(0).unwrap().last_applied < ins_idx)
    {
        assert!(Instant::now() < deadline, "replicas did not apply follow-up INSERT");
        std::thread::sleep(Duration::from_millis(25));
    }

    let expected = vec![
        (1, "updated".into()),
        (2, "updated".into()),
        (3, "newer".into()),
        (4, "d".into()),
        (10, "post1".into()),
        (11, "post2".into()),
    ];
    assert_eq!(query_id_v_final(&dbs[leader_idx], "t"), expected);
    assert_eq!(
        query_id_v_final(&dbs[follower_idx], "t"),
        expected,
        "follower live state after post-update INSERT must match leader"
    );

    // Shut down without flushing follower and reopen follower DB directly.
    for n in &nodes {
        n.stop();
    }
    drop(nodes);
    drop(dbs);
    let reopened = TrajectDb::open(DbConfig::new(&db_dirs[follower_idx])).unwrap();
    assert_eq!(
        query_id_v_final(&reopened, "t"),
        expected,
        "follower post-update inserts must survive reopen"
    );
}

/// Encrypted-column `ALTER TABLE` (`ADD COLUMN ... ENCRYPTED WITH KEY`) must fail instead of
/// reporting success when resetting the pre-ALTER WAL fails, so a crash immediately after never
/// leaves the database unable to reopen.
#[cfg(unix)]
#[test]
fn encrypted_column_alter_fails_when_wal_reset_fails_and_reopens_cleanly() {
    let g = DirGuard(temp_dir("enc_alter_wal_reset"));
    let ct_dir = g.0.join("custom_tables");
    let mut cfg = DbConfig::new(&g.0);
    let kr = trajectdb::crypto::aead::KeyRing::new(1, [0x11u8; 32]);
    kr.register_named_key("pii_k1", [0x42u8; 32]).unwrap();
    cfg.key_ring = Some(kr);

    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.query("CREATE TABLE enc_t (id Int64, body String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO enc_t VALUES (1, 'hello'), (2, 'world')")
            .unwrap();

        let wal_path = ct_dir.join("enc_t.wal");
        assert!(wal_path.exists());
        // Make `custom_tables/` read-only so `flush_state_locked` can write segments + manifest
        // inside `custom_tables/enc_t/`, while resetting `custom_tables/enc_t.wal` fails.
        set_dir_mode(&ct_dir, 0o555);
        assert_dir_unwritable(&ct_dir);

        let alter_res =
            db.query("ALTER TABLE enc_t ADD COLUMN secret String ENCRYPTED WITH KEY 'pii_k1'");
        // Restore directory permissions before checking assertions/reopening.
        set_dir_mode(&ct_dir, 0o755);

        assert!(
            alter_res.is_err(),
            "ALTER TABLE adding an encrypted column must fail when WAL reset fails"
        );
        // Drop without flushing to simulate an immediate crash after the failed ALTER.
    }

    // Reopen must succeed cleanly with all pre-ALTER rows intact and no unsealed-WAL error.
    let reopened = TrajectDb::open(cfg.clone()).unwrap();
    let res = reopened
        .query("SELECT id, body FROM enc_t ORDER BY id")
        .unwrap();
    assert_eq!(res.rows.len(), 2, "got {:?}", res.rows);
    assert_eq!(res.rows[0][0].as_i64(), Some(1));
    assert_eq!(res.rows[1][0].as_i64(), Some(2));

    // Once writable again, retrying the encrypted ALTER succeeds and persists across reopen.
    reopened
        .query("ALTER TABLE enc_t ADD COLUMN secret String ENCRYPTED WITH KEY 'pii_k1'")
        .unwrap();
    reopened
        .query("INSERT INTO enc_t (id, body, secret) VALUES (3, 'post', 'classified')")
        .unwrap();
    drop(reopened);

    let reopened2 = TrajectDb::open(cfg).unwrap();
    let res2 = reopened2
        .query("SELECT id, body, secret FROM enc_t ORDER BY id")
        .unwrap();
    assert_eq!(res2.rows.len(), 3, "got {:?}", res2.rows);
    assert_eq!(res2.rows[2][2].as_str(), Some("classified"));
}
