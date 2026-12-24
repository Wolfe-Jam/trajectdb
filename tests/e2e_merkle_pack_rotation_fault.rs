//! Regression tests for atomic Merkle pack rotation: if creating `pack_(N+1).pak` fails,
//! `active_pack_id`, `active_pack`, and `active_pack_len` must remain on pack N so both
//! payloads that still fit pack N and larger payloads after the shortage clears continue
//! working and reading back before and after restart.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::storage::merkle_dag::MerkleDagStore;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_merkle_rot_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic incompressible payload of `len` bytes seeded by `seed` so solid-block
/// compression does not shrink it below `len`, letting the test reach the 64 MiB pack
/// threshold in a few fast writes.
fn incompressible_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    while out.len() < len {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let z = s ^ (s >> 30);
        out.extend_from_slice(&z.to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn merkle_pack_rotation_open_failure_does_not_corrupt_active_pack_state() {
    let tmp = TempDir::new("open_fail");
    let merkle_dir = tmp.0.join("merkle");
    let mut store = MerkleDagStore::open(&merkle_dir).expect("open merkle store");

    // Fill pack_000001.pak close to the 64 MiB rotation threshold (~63 MiB).
    // Leave enough headroom (~1 MiB) so small payloads still fit pack 1 while a 2 MiB
    // payload triggers rotation.
    let mut seed_hashes = Vec::new();
    for i in 0..63u64 {
        let payload = incompressible_payload(100 + i, 1024 * 1024);
        let h = store.put_chunk_bytes(&payload).expect("seed 1 MiB chunk");
        seed_hashes.push((h, payload));
    }
    store.sync_local_only().expect("flush initial pack 1 data");

    let pack1 = merkle_dir.join("pack_000001.pak");
    let pack1_len = fs::metadata(&pack1).expect("pack 1 exists").len();
    assert!(
        pack1_len > 60 * 1024 * 1024 && pack1_len < 64 * 1024 * 1024,
        "expected pack 1 near 64 MiB, got {pack1_len} bytes"
    );

    // Inject an open failure specifically on pack_000002.pak by pre-creating a directory
    // at that exact path. Writing pack_000001.idx succeeds, then opening pack_000002.pak
    // fails with EISDIR (simulating transient EMFILE/ENOSPC right at the new pack open).
    let pack2 = merkle_dir.join("pack_000002.pak");
    fs::create_dir(&pack2).expect("inject directory obstacle at pack_000002.pak");

    let blocked_payload = incompressible_payload(999, 2 * 1024 * 1024);
    let rot_err = store.put_chunk_bytes(&blocked_payload);
    assert!(
        rot_err.is_err(),
        "rotation must fail while pack_000002.pak cannot be opened"
    );
    let pack1_idx = merkle_dir.join("pack_000001.idx");
    assert!(
        pack1_idx.is_file(),
        "pack_000001.idx must be written before opening pack_000002.pak"
    );

    // Drop the store while pack_000002.pak is still blocked (simulating restart after the
    // failed rotation), then clear the obstacle and reopen.
    drop(store);
    fs::remove_dir(&pack2).expect("clear obstacle at pack_000002.pak");

    // (a) After reopening, append a small payload that still fits in pack 1 (leaving
    //     pack_000001.idx stale relative to pack_000001.pak), verify pack 1 grew and pack 2
    //     does not exist, and verify the payload survives a second reopen before pack 2 exists.
    let mut store = MerkleDagStore::open(&merkle_dir).expect("reopen after failed rotation");
    let small_payload = incompressible_payload(1001, 4096);
    let small_hash = store
        .put_chunk_bytes(&small_payload)
        .expect("small payload fitting pack 1 must succeed");
    store.sync_local_only().expect("sync small payload");
    let pack1_len_after_small = fs::metadata(&pack1).expect("pack 1 exists").len();
    assert!(
        pack1_len_after_small > pack1_len,
        "small payload must append to pack_000001.pak ({pack1_len_after_small} > {pack1_len})"
    );
    assert!(!pack2.exists(), "pack_000002.pak must not exist yet");
    assert_eq!(
        store.get_chunk_bytes(small_hash).unwrap(),
        small_payload,
        "small payload must be readable before restart"
    );
    drop(store);

    let mut store = MerkleDagStore::open(&merkle_dir).expect("reopen with small payload in pack 1");
    assert_eq!(
        store.get_chunk_bytes(seed_hashes[0].0).unwrap(),
        seed_hashes[0].1
    );
    assert_eq!(
        store.get_chunk_bytes(small_hash).unwrap(),
        small_payload,
        "small payload appended to pack 1 after failed rotation must survive reopen"
    );

    // (b) Crash-window check: append a second small payload to pack 1, then fail rotation
    //     right at open(pack_000002.pak) again. Because pack_000001.idx is refreshed BEFORE
    //     pack_000002.pak is opened, even if the process crashes immediately after creating
    //     an empty pack_000002.pak (making pack 1 sealed on restart), both post-fault small
    //     payloads are already present in pack_000001.idx and remain readable after reopen.
    let small2_payload = incompressible_payload(1004, 4096);
    let small2_hash = store
        .put_chunk_bytes(&small2_payload)
        .expect("second small payload fitting pack 1 must succeed");
    store.sync_local_only().expect("sync second small payload");

    fs::create_dir(&pack2).expect("re-inject directory obstacle at pack_000002.pak");
    assert!(
        store.put_chunk_bytes(&blocked_payload).is_err(),
        "second blocked rotation must fail at open after refreshing pack_000001.idx"
    );
    drop(store);
    fs::remove_dir(&pack2).expect("clear second obstacle at pack_000002.pak");

    fs::File::create(&pack2).expect("simulate empty pack_000002.pak created before crash");
    let crash_reopened = MerkleDagStore::open(&merkle_dir).expect("reopen with sealed pack 1");
    assert_eq!(
        crash_reopened.get_chunk_bytes(small_hash).unwrap(),
        small_payload,
        "sealed pack 1 index must include small payload written after earlier failed rotation"
    );
    assert_eq!(
        crash_reopened.get_chunk_bytes(small2_hash).unwrap(),
        small2_payload,
        "sealed pack 1 index must include second small payload written before rotation retry"
    );
    drop(crash_reopened);
    fs::remove_file(&pack2).expect("remove simulated empty pack_000002.pak");

    // (c) Same-process recovery without restart: fail rotation once, clear the obstacle in
    //     the live store, and verify larger payloads rotate into pack_000002.pak (without
    //     skipping pack numbers or corrupting active_pack_id).
    let mut store = MerkleDagStore::open(&merkle_dir).expect("reopen before live recovery");
    fs::create_dir(&pack2).expect("inject third obstacle at pack_000002.pak");
    let large1 = incompressible_payload(1002, 2 * 1024 * 1024);
    assert!(
        store.put_chunk_bytes(&large1).is_err(),
        "live rotation must fail while obstacle exists"
    );
    fs::remove_dir(&pack2).expect("clear third obstacle at pack_000002.pak");

    let large1_hash = store
        .put_chunk_bytes(&large1)
        .expect("first post-recovery rotation payload must succeed");
    let large2 = incompressible_payload(1003, 2 * 1024 * 1024);
    let large2_hash = store
        .put_chunk_bytes(&large2)
        .expect("second post-recovery payload must succeed");
    store.sync_local_only().expect("sync rotated payloads");

    assert_eq!(store.get_chunk_bytes(large1_hash).unwrap(), large1);
    assert_eq!(store.get_chunk_bytes(large2_hash).unwrap(), large2);
    assert!(pack2.is_file(), "pack_000002.pak must exist after recovery");
    assert!(
        !merkle_dir.join("pack_000003.pak").exists(),
        "failed rotation must not skip pack_000002.pak"
    );
    drop(store);

    // Restart and verify every payload (seeded, small pre-rotation, and rotated) reads back.
    let mut reopened = MerkleDagStore::open(&merkle_dir).expect("reopen merkle store");
    assert_eq!(
        reopened.get_chunk_bytes(seed_hashes[0].0).unwrap(),
        seed_hashes[0].1
    );
    assert_eq!(reopened.get_chunk_bytes(small_hash).unwrap(), small_payload);
    assert_eq!(
        reopened.get_chunk_bytes(small2_hash).unwrap(),
        small2_payload
    );
    assert_eq!(reopened.get_chunk_bytes(large1_hash).unwrap(), large1);
    assert_eq!(reopened.get_chunk_bytes(large2_hash).unwrap(), large2);

    // Positive control: post-restart writes also succeed and read back cleanly.
    let after_restart = incompressible_payload(2000, 64 * 1024);
    let after_hash = reopened
        .put_chunk_bytes(&after_restart)
        .expect("post-restart write must succeed");
    reopened.sync_local_only().unwrap();
    assert_eq!(reopened.get_chunk_bytes(after_hash).unwrap(), after_restart);
}
