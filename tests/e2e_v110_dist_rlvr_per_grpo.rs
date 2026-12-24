//! End-to-End Test Suite for TrajectDB v1.10.0 Track 5:
//! Multi-Node Distributed RLVR / VLA Streaming Feeder, `O(log N)` PER SumTree,
//! Live Hot+Cold GRPO Group-Balanced Sampler, Fault-Tolerant Resumable `TDBCUR01` Cursors,
//! Streaming `TDBDL1` Wire Framing + Arrow RecordBatch Codec, and Zero-Dep Python Connectors.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use arrow_schema::DataType;

use trajectdb::error::DbError;
use trajectdb::storage::dlpack_feeder::{
    active_dlpack_tensors, decode_dlpack_stream_frame, decode_dlpack_stream_frame_aligned,
    decode_dlpack_stream_frames, encode_dlpack_stream_frame, grpo_batch_from_arrow_ipc,
    grpo_batch_to_arrow_ipc, grpo_checkpoint_group_id, next_dlpack_stream_frame_len,
    pack_grpo_batch_to_arrow,
    unpack_grpo_batch_from_arrow, AlignedTensorBuffer, ColdRolloutBatch, DLDataType,
    DistributedStreamCursor, GrpoMicroBatch, GrpoRolloutRecord, GrpoSamplerConfig,
    GrpoStreamSampler, NamedTensorRef, PerSumTree, PerSumTreeConfig, ShmRingConfig,
    ShmTensorProducer, SplitMix64, TDBDL1_FLAG_CRC32C, TDBDL1_FLAG_FINAL_FRAME,
    TDBDL1_HEADER_SIZE, TENSOR_ALIGNMENT,
};

static V110_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_path(tag: &str, ext: &str) -> PathBuf {
    let id = V110_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("trajectdb_v110_t5_{tag}_{pid}_{id}.{ext}"))
}

struct TempPathGuard(PathBuf);
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn make_rollout(
    rollout_id: u64,
    group_id: u64,
    tenant_id: &str,
    policy_version: u64,
    reward: f32,
) -> GrpoRolloutRecord {
    let seq_len = 8 + ((rollout_id as usize * 13) % 25); // variable lengths 8..32
    let token_ids: Vec<i64> = (0..seq_len)
        .map(|t| (group_id as i64) * 1_000 + (rollout_id as i64 % 97) * 10 + (t as i64) + 1)
        .collect();
    let attention_mask = vec![1u8; seq_len];
    GrpoRolloutRecord {
        rollout_id,
        rollout_group_id: group_id,
        tenant_id: tenant_id.to_string(),
        generation_id: String::new(),
        policy_version,
        token_ids,
        attention_mask,
        reward,
    }
}

fn assert_grpo_batches_bit_exact(a: &[GrpoMicroBatch], b: &[GrpoMicroBatch]) {
    assert_eq!(a.len(), b.len(), "batch count mismatch");
    for (idx, (lhs, rhs)) in a.iter().zip(b.iter()).enumerate() {
        assert_eq!(lhs.batch_seq, rhs.batch_seq, "batch {idx} batch_seq mismatch");
        assert_eq!(lhs.epoch, rhs.epoch, "batch {idx} epoch mismatch");
        assert_eq!(lhs.rank, rhs.rank, "batch {idx} rank mismatch");
        assert_eq!(lhs.world_size, rhs.world_size, "batch {idx} world_size mismatch");
        assert_eq!(lhs.tenant_id, rhs.tenant_id, "batch {idx} tenant_id mismatch");
        assert_eq!(lhs.group_count, rhs.group_count, "batch {idx} group_count mismatch");
        assert_eq!(lhs.rollout_ids, rhs.rollout_ids, "batch {idx} rollout_ids mismatch");
        assert_eq!(
            lhs.policy_versions, rhs.policy_versions,
            "batch {idx} policy_versions mismatch"
        );
        assert_eq!(lhs.next_cursor, rhs.next_cursor, "batch {idx} next_cursor mismatch");
        assert_eq!(
            lhs.cursor_token, rhs.cursor_token,
            "batch {idx} cursor_token mismatch"
        );
        assert_eq!(lhs.packed.batch_size, rhs.packed.batch_size);
        assert_eq!(lhs.packed.seq_len, rhs.packed.seq_len);
        assert_eq!(
            lhs.packed.token_ids.as_slice(),
            rhs.packed.token_ids.as_slice(),
            "batch {idx} token_ids bytes mismatch"
        );
        assert_eq!(
            lhs.packed.attention_mask.as_slice(),
            rhs.packed.attention_mask.as_slice(),
            "batch {idx} attention_mask bytes mismatch"
        );
        assert_eq!(
            lhs.packed.rewards.as_slice(),
            rhs.packed.rewards.as_slice(),
            "batch {idx} rewards bytes mismatch"
        );
        assert_eq!(
            lhs.packed.advantages.as_slice(),
            rhs.packed.advantages.as_slice(),
            "batch {idx} advantages bytes mismatch"
        );
        assert_eq!(
            lhs.packed.prompt_group_ids.as_slice(),
            rhs.packed.prompt_group_ids.as_slice(),
            "batch {idx} prompt_group_ids bytes mismatch"
        );
    }
}

#[test]
fn test_01_per_sumtree_statistical_proportionality_and_exact_is_weights() {
    // 1. Alpha = 1.0: 10 high-priority items (p=10.0) vs 10 low-priority items (p=1.0).
    //    Over 50,000 stratified draws, high-priority items must be sampled ~10x more often!
    let mut tree = PerSumTree::new(64, 1.0, 1e-6, 1e-9).unwrap();
    for id in 0..10u64 {
        assert_eq!(tree.push(id, 10.0).unwrap(), None);
    }
    for id in 10..20u64 {
        assert_eq!(tree.push(id, 1.0).unwrap(), None);
    }
    assert_eq!(tree.len(), 20);

    let mut rng = SplitMix64::new(0x5EED_1100_0001);
    let mut high_draws = 0usize;
    let mut low_draws = 0usize;
    let mut per_id_counts = [0usize; 20];

    for _ in 0..500 {
        let batch = tree.sample_batch(100, 0.5, &mut rng).unwrap();
        assert_eq!(batch.sample_ids.len(), 100);
        for &sid in &batch.sample_ids {
            per_id_counts[sid as usize] += 1;
            if sid < 10 {
                high_draws += 1;
            } else {
                low_draws += 1;
            }
        }
    }
    assert_eq!(high_draws + low_draws, 50_000);
    let ratio = (high_draws as f64) / (low_draws as f64);
    assert!(
        (9.6..=10.4).contains(&ratio),
        "expected ~10x proportionality over 50k draws, got ratio={ratio:.4} (high={high_draws}, low={low_draws})"
    );
    // Stratified sampling guarantees every single item receives significant draws.
    for (id, &cnt) in per_id_counts.iter().enumerate() {
        assert!(cnt > 300, "item {id} unexpectedly under-sampled: {cnt}");
    }

    // 2. Alpha = 0.6 proportionality check: ratio should match (10^0.6) ≈ 3.9811!
    let mut tree_a06 = PerSumTree::new(64, 0.6, 1e-6, 1e-9).unwrap();
    for id in 0..10u64 {
        tree_a06.push(id, 10.0).unwrap();
    }
    for id in 10..20u64 {
        tree_a06.push(id, 1.0).unwrap();
    }
    let mut rng2 = SplitMix64::new(0x5EED_1100_0002);
    let mut high_a06 = 0usize;
    let mut low_a06 = 0usize;
    for _ in 0..500 {
        let b = tree_a06.sample_batch(100, 0.4, &mut rng2).unwrap();
        for &sid in &b.sample_ids {
            if sid < 10 {
                high_a06 += 1;
            } else {
                low_a06 += 1;
            }
        }
    }
    let expected_a06 = (10.0_f64 + 1e-6).powf(0.6) / (1.0_f64 + 1e-6).powf(0.6);
    let ratio_a06 = (high_a06 as f64) / (low_a06 as f64);
    assert!(
        (ratio_a06 - expected_a06).abs() < 0.2,
        "alpha=0.6 ratio mismatch: got {ratio_a06:.4}, expected {expected_a06:.4}"
    );

    // 3. Exact IS weight formula check across multiple beta values:
    //    w_i = (N * P(i))^(-beta) / max_{j in 0..N} (N * P(j))^(-beta) in (0, 1].
    let mut is_tree = PerSumTree::new(32, 0.7, 1e-6, 1e-9).unwrap();
    let raw_prios = [0.05, 0.25, 1.0, 3.5, 12.0, 50.0, 0.0, 7.25];
    for (i, &p) in raw_prios.iter().enumerate() {
        is_tree.push(100 + i as u64, p).unwrap();
    }
    let n = is_tree.len() as f64;
    let total = is_tree.total_priority();
    let min_leaf = is_tree.min_leaf_priority().unwrap();

    for &beta in &[0.0, 0.4, 0.75, 1.0, 1.5] {
        let batch = is_tree.sample_batch_seeded(64, beta, 0xCAFE_0001).unwrap();
        // Determinism check: identical seed produces bit-identical samples & weights.
        let batch_repeat = is_tree.sample_batch_seeded(64, beta, 0xCAFE_0001).unwrap();
        assert_eq!(batch, batch_repeat);

        let max_raw_w = (n * (min_leaf / total)).powf(-beta);
        for ((&sid, &leaf_w), &got_w) in batch
            .sample_ids
            .iter()
            .zip(batch.priorities.iter())
            .zip(batch.importance_weights.iter())
        {
            assert!(got_w > 0.0 && got_w <= 1.0, "IS weight {got_w} out of (0, 1]");
            assert_eq!(Some(leaf_w), is_tree.get_priority(sid));
            let p_i = leaf_w / total;
            let expected_w = if beta == 0.0 {
                1.0
            } else {
                (n * p_i).powf(-beta) / max_raw_w
            };
            assert!(
                (got_w - expected_w).abs() < 1e-12,
                "IS weight mismatch for sid={sid} beta={beta}: got={got_w}, expected={expected_w}"
            );
        }
    }
}

#[test]
fn test_02_per_sumtree_eviction_validation_100k_drift_recalibration_and_per01_checkpoint() {
    // 1. Capacity ring-buffer eviction + live update_priority / update_priorities.
    let mut tree = PerSumTree::with_config(
        PerSumTreeConfig::new(64)
            .with_alpha(0.6)
            .with_eps(1e-6)
            .with_min_priority(1e-8)
            .with_recalibrate_interval(128),
    )
    .unwrap();

    for id in 0..200u64 {
        let evicted = tree.push(id, ((id % 17) as f64) + 0.5).unwrap();
        if id < 64 {
            assert_eq!(evicted, None);
        } else {
            assert_eq!(evicted, Some(id - 64));
        }
    }
    assert_eq!(tree.len(), 64);
    for old_id in 0..136u64 {
        assert!(!tree.contains(old_id));
        assert!(!tree.update_priority(old_id, 5.0).unwrap());
    }
    for live_id in 136..200u64 {
        assert!(tree.contains(live_id));
    }

    // 2. Fail-closed NaN / Inf / negative rejection + atomic batch update rollback guarantee.
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0001, -1e9] {
        assert!(matches!(
            tree.push(9999, bad),
            Err(DbError::InvalidArgument(_))
        ));
        assert!(matches!(
            tree.update_priority(150, bad),
            Err(DbError::InvalidArgument(_))
        ));
    }
    let before_total = tree.total_priority();
    let before_150 = tree.get_priority(150).unwrap();
    // Atomic batch update: item 1 is valid, item 2 is NaN -> ENTIRE batch rejected, state untouched!
    let batch_err = tree.update_priorities(&[(150, 99.0), (151, f64::NAN)]);
    assert!(matches!(batch_err, Err(DbError::InvalidArgument(_))));
    assert_eq!(tree.total_priority(), before_total);
    assert_eq!(tree.get_priority(150).unwrap(), before_150);

    // Zero priority strictly clamped > 0.0 even when eps == 0.0.
    let mut zero_tree = PerSumTree::new(8, 1.0, 0.0, 1e-7).unwrap();
    zero_tree.push(1, 0.0).unwrap();
    assert_eq!(zero_tree.get_priority(1).unwrap(), 1e-7);
    assert!(zero_tree.total_priority() > 0.0);

    // 3. 100,000-update floating-point drift torture test (huge 1e12 spikes + tiny 1e-6 tails).
    let mut drift_tree = PerSumTree::with_config(
        PerSumTreeConfig::new(1024)
            .with_alpha(1.0)
            .with_eps(1e-6)
            .with_min_priority(1e-9)
            .with_recalibrate_interval(4096),
    )
    .unwrap();
    for id in 0..1024u64 {
        drift_tree.push(id, 1.0).unwrap();
    }
    let mut rng = SplitMix64::new(0xD1F7_0100_0000);
    for step in 0..100_000u64 {
        let id = rng.next_u64() % 1024;
        let p = match step % 5 {
            0 => 1e12,
            1 => 1e-6,
            2 => 0.0,
            3 => 1e6 * rng.next_f64_unit(),
            _ => 0.25 + rng.next_f64_unit() * 10.0,
        };
        assert!(drift_tree.update_priority(id, p).unwrap());
    }
    assert!(
        drift_tree.recalibration_count() >= 24,
        "expected >= 24 automatic recalibrations over 100k updates, got {}",
        drift_tree.recalibration_count()
    );
    let exact_sum = drift_tree.exact_leaf_sum();
    let tree_sum = drift_tree.total_priority();
    let rel_err = (tree_sum - exact_sum).abs() / exact_sum.max(1e-30);
    assert!(
        rel_err < 1e-12,
        "100k-update drift exceeded 1e-12: tree_sum={tree_sum}, exact_sum={exact_sum}, rel_err={rel_err:e}"
    );
    let mut brute_min = f64::INFINITY;
    for id in 0..1024u64 {
        brute_min = brute_min.min(drift_tree.get_priority(id).unwrap());
    }
    assert_eq!(drift_tree.min_leaf_priority().unwrap(), brute_min);

    // 4. `PER01` + CRC32C binary checkpoint roundtrip (memory + crash-safe disk + tamper rejection).
    let ckpt_bytes = drift_tree.to_checkpoint_bytes();
    assert_eq!(&ckpt_bytes[..5], b"PER01");
    let restored = PerSumTree::from_checkpoint_bytes(&ckpt_bytes).unwrap();
    assert_eq!(restored.capacity(), drift_tree.capacity());
    assert_eq!(restored.len(), drift_tree.len());
    assert_eq!(restored.total_priority(), drift_tree.total_priority());
    assert_eq!(restored.min_leaf_priority(), drift_tree.min_leaf_priority());

    let s_orig = drift_tree.sample_batch_seeded(64, 0.6, 0xABCD).unwrap();
    let s_rest = restored.sample_batch_seeded(64, 0.6, 0xABCD).unwrap();
    assert_eq!(s_orig, s_rest);

    // Verify exact ring eviction parity after checkpoint restore!
    let mut orig_after = drift_tree.clone();
    let mut rest_after = restored.clone();
    for new_id in 10_000..10_020u64 {
        assert_eq!(
            orig_after.push(new_id, 3.5).unwrap(),
            rest_after.push(new_id, 3.5).unwrap()
        );
    }

    // Atomic disk save/load roundtrip.
    let ckpt_path = unique_tmp_path("per01_ckpt", "bin");
    let _guard = TempPathGuard(ckpt_path.clone());
    drift_tree.save_checkpoint(&ckpt_path).unwrap();
    let disk_restored = PerSumTree::load_checkpoint(&ckpt_path).unwrap();
    assert_eq!(
        disk_restored.sample_batch_seeded(32, 0.5, 0x9999).unwrap(),
        drift_tree.sample_batch_seeded(32, 0.5, 0x9999).unwrap()
    );

    // Tamper rejection: corrupt header, payload, CRC, and truncation.
    let mut bad_magic = ckpt_bytes.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&bad_magic),
        Err(DbError::Corruption(_))
    ));
    let mut bad_body = ckpt_bytes.clone();
    let mid = bad_body.len() / 2;
    bad_body[mid] ^= 0x01;
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&bad_body),
        Err(DbError::Corruption(_))
    ));
    let mut bad_crc = ckpt_bytes.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x80;
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&bad_crc),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&ckpt_bytes[..ckpt_bytes.len() - 5]),
        Err(DbError::Corruption(_))
    ));
}

#[test]
fn test_03_grpo_sampler_hot_cold_world8_1000_groups_8000_rollouts_isolation_and_staleness() {
    const WORLD_SIZE: u32 = 8;
    const GROUP_SIZE: usize = 8;
    const TENANT_A: &str = "frontier_lab_a";
    const TENANT_B: &str = "rival_tenant_b";
    const MIN_POLICY_VER: u64 = 10;

    let mut sampler = GrpoStreamSampler::new();
    let mut next_rid = 1u64;
    let mut expected_eligible_groups = BTreeSet::new();
    let mut expected_rewards_by_group: HashMap<u64, BTreeMap<u64, f32>> = HashMap::new();

    // 1,000 prompt groups * G = 8 = 8,000 rollouts for TENANT_A:
    // - Groups 0..500: non-zero-variance, flushed to cold columnar batches
    // - Groups 500..600: non-zero-variance, SPLIT-TIER (4 in cold, 4 in hot!)
    // - Groups 600..850: non-zero-variance, live in hot memtable
    // - Groups 850..900: zero-variance ALL-PASS (reward = 1.0) -> skipped
    // - Groups 900..950: zero-variance ALL-FAIL (reward = 0.0) -> skipped
    // - Groups 950..990: stale policy_version = 9 (< 10) -> filtered
    // - Groups 990..1000: mixed policy_version (3 stale + 5 fresh < G=8) -> incomplete & skipped
    let mut cold_stage = Vec::new();
    for g in 0..1_000u64 {
        for k in 0..GROUP_SIZE {
            let rid = next_rid;
            next_rid += 1;
            let (pv, reward) = if g < 850 {
                let r = if k < 3 {
                    0.0
                } else if k < 6 {
                    0.5
                } else {
                    1.0
                };
                (MIN_POLICY_VER + (g % 3), r)
            } else if g < 900 {
                (MIN_POLICY_VER, 1.0)
            } else if g < 950 {
                (MIN_POLICY_VER, 0.0)
            } else if g < 990 {
                (MIN_POLICY_VER - 1, (k as f32) * 0.1)
            } else {
                let ver = if k < 3 {
                    MIN_POLICY_VER - 1
                } else {
                    MIN_POLICY_VER
                };
                (ver, if k % 2 == 0 { 1.0 } else { 0.0 })
            };
            let rec = make_rollout(rid, g, TENANT_A, pv, reward);

            if g < 850 {
                let ck_gid = grpo_checkpoint_group_id(g, "", pv);
                expected_eligible_groups.insert(ck_gid);
                expected_rewards_by_group
                    .entry(ck_gid)
                    .or_default()
                    .insert(rid, reward);
            }

            if g < 500 {
                cold_stage.push(rec);
            } else if g < 600 {
                if k < 4 {
                    cold_stage.push(rec);
                } else {
                    sampler.ingest_rollout(rec).unwrap();
                }
            } else if g < 900 {
                sampler.ingest_rollout(rec).unwrap();
            } else {
                cold_stage.push(rec);
            }
        }
    }

    // Flush first batch via ColdRolloutBatch::from_records -> ingest_batch, and flush partial hot -> cold!
    let split = cold_stage.len() / 2;
    let cold_batch_0 = ColdRolloutBatch::from_records(&cold_stage[..split]).unwrap();
    let cold_batch_1 = ColdRolloutBatch::from_records(&cold_stage[split..]).unwrap();
    sampler.ingest_batch(cold_batch_0).unwrap();
    sampler.ingest_batch(cold_batch_1).unwrap();

    // Inject 200 groups * 8 = 1,600 rollouts for TENANT_B (must be strictly isolated!).
    for g in 10_000..10_200u64 {
        for k in 0..GROUP_SIZE {
            let rid = next_rid;
            next_rid += 1;
            let reward = if k % 2 == 0 { 1.0 } else { 0.0 };
            sampler
                .ingest_rollout(make_rollout(rid, g, TENANT_B, MIN_POLICY_VER + 1, reward))
                .unwrap();
        }
    }
    assert!(sampler.hot_len() > 0 && sampler.cold_len() > 0);
    assert_eq!(sampler.total_rollouts(), 8_000 + 1_600);

    let cfg = GrpoSamplerConfig::new(TENANT_A, GROUP_SIZE, 8)
        .with_min_policy_version(MIN_POLICY_VER)
        .with_skip_zero_variance_groups(true)
        .with_advantage_eps(1e-8)
        .with_pad_token_id(-100);

    // Concurrent multi-rank stress test across 8 parallel worker threads!
    let shared_sampler = Arc::new(sampler);
    let mut handles = Vec::new();
    for rank in 0..WORLD_SIZE {
        let s = Arc::clone(&shared_sampler);
        let c = cfg.clone();
        handles.push(thread::spawn(move || {
            s.sample_rank_batches(&c, rank, WORLD_SIZE, 2, 0xFACE_B00C_1100)
                .unwrap()
        }));
    }

    let mut seen_groups = BTreeSet::new();
    let mut seen_rollouts = BTreeSet::new();
    let mut rank_group_counts = Vec::new();

    for (rank, h) in handles.into_iter().enumerate() {
        let (batches, stats) = h.join().unwrap();
        assert_eq!(stats.eligible_groups_total, 850);
        assert_eq!(stats.zero_variance_groups_skipped, 100);
        assert_eq!(stats.incomplete_groups_skipped, 10);
        assert_eq!(stats.filtered_other_tenant, 1_600);
        assert_eq!(stats.filtered_stale_policy, 40 * 8 + 10 * 3);
        rank_group_counts.push(stats.rank_groups_assigned);

        let mut local_groups = 0usize;
        for batch in &batches {
            assert_eq!(batch.rank, rank as u32);
            assert_eq!(batch.world_size, WORLD_SIZE);
            assert_eq!(batch.tenant_id, TENANT_A);
            assert_eq!(batch.packed.batch_size, batch.group_count * GROUP_SIZE);
            local_groups += batch.group_count;

            let gids = batch.packed.prompt_group_ids.as_u64_slice().unwrap();
            let rews = batch.packed.rewards.as_f32_slice().unwrap();
            let advs = batch.packed.advantages.as_f32_slice().unwrap();

            // Every group inside the batch must be contiguous, complete, and exact-advantage normalized!
            for g_chunk in 0..batch.group_count {
                let s = g_chunk * GROUP_SIZE;
                let e = s + GROUP_SIZE;
                let gid = gids[s];
                assert!(
                    seen_groups.insert(gid),
                    "DUPLICATE group {gid} across ranks!"
                );
                assert!(expected_eligible_groups.contains(&gid));

                let mut sum_adv = 0.0f64;
                let mut sum_sq_adv = 0.0f64;
                let expected_map = &expected_rewards_by_group[&gid];
                let mean_r: f64 = rews[s..e].iter().map(|&r| r as f64).sum::<f64>() / (GROUP_SIZE as f64);
                let var_r: f64 = rews[s..e]
                    .iter()
                    .map(|&r| {
                        let d = (r as f64) - mean_r;
                        d * d
                    })
                    .sum::<f64>()
                    / (GROUP_SIZE as f64);
                let std_r = var_r.sqrt() + 1e-8;

                for i in s..e {
                    assert_eq!(gids[i], gid, "split group inside micro-batch");
                    let rid = batch.rollout_ids[i];
                    assert!(seen_rollouts.insert(rid), "DUPLICATE rollout {rid}");
                    assert!(batch.policy_versions[i] >= MIN_POLICY_VER);
                    assert_eq!(rews[i], expected_map[&rid]);

                    let expected_adv = (((rews[i] as f64) - mean_r) / std_r) as f32;
                    assert!(
                        (advs[i] - expected_adv).abs() < 1e-6,
                        "advantage mismatch on gid={gid} rid={rid}: got {}, expected {expected_adv}",
                        advs[i]
                    );
                    sum_adv += advs[i] as f64;
                    sum_sq_adv += (advs[i] as f64) * (advs[i] as f64);
                }

                let adv_mean = sum_adv / (GROUP_SIZE as f64);
                let adv_std = (sum_sq_adv / (GROUP_SIZE as f64) - adv_mean * adv_mean).sqrt();
                assert!(
                    adv_mean.abs() < 1e-5,
                    "group {gid} advantage mean expected 0, got {adv_mean}"
                );
                assert!(
                    (adv_std - 1.0).abs() < 1e-4,
                    "group {gid} advantage std expected ~1.0, got {adv_std}"
                );
            }
        }
        assert_eq!(local_groups, stats.rank_groups_assigned);
    }

    // Union across all 8 ranks == 100% of 850 non-zero-variance groups (0 duplicates, 0 omissions)!
    assert_eq!(seen_groups, expected_eligible_groups);
    assert_eq!(seen_rollouts.len(), 850 * GROUP_SIZE);
    // Load balance: 850 / 8 = 106 rem 2 -> ranks get 107 or 106.
    let min_g = *rank_group_counts.iter().min().unwrap();
    let max_g = *rank_group_counts.iter().max().unwrap();
    assert!(max_g - min_g <= 1, "unbalanced rank shards: {rank_group_counts:?}");

    // Tenant isolation check for TENANT_B: ONLY sees its 200 groups, ZERO leakage from TENANT_A!
    let cfg_b = GrpoSamplerConfig::new(TENANT_B, GROUP_SIZE, 10)
        .with_min_policy_version(MIN_POLICY_VER);
    let (batches_b, stats_b) = shared_sampler
        .sample_rank_batches(&cfg_b, 0, 1, 0, 42)
        .unwrap();
    assert_eq!(stats_b.eligible_groups_total, 200);
    let expected_b_groups: BTreeSet<u64> = (10_000..10_200u64)
        .map(|g| grpo_checkpoint_group_id(g, "", MIN_POLICY_VER + 1))
        .collect();
    for b in &batches_b {
        for &gid in b.packed.prompt_group_ids.as_u64_slice().unwrap() {
            assert!(expected_b_groups.contains(&gid), "cross-tenant leak gid={gid}");
        }
    }

    // With skip_zero_variance_groups = false: includes all 950 fresh complete groups (850 + 100)!
    let cfg_keep_zv = cfg.clone().with_skip_zero_variance_groups(false);
    let (_, stats_zv) = shared_sampler
        .sample_rank_batches(&cfg_keep_zv, 0, 1, 0, 42)
        .unwrap();
    assert_eq!(stats_zv.eligible_groups_total, 950);
    assert_eq!(stats_zv.zero_variance_groups_skipped, 0);
}

#[test]
fn test_04_preemption_resume_cursor_bit_exact_and_hmac_tamper_rejection() {
    const WORLD_SIZE: u32 = 8;
    const RANK: u32 = 3;
    const GROUP_SIZE: usize = 8;
    const EPOCH: u64 = 5;
    const SEED: u64 = 0xBEEF_CAFE_1100;
    let signing_key: [u8; 32] = [0x42; 32];

    let mut all_records = Vec::new();
    let mut rid = 1u64;
    for g in 0..400u64 {
        for k in 0..GROUP_SIZE {
            let reward = if k < 4 { 0.0 } else { 1.0 + (k as f32) * 0.1 };
            all_records.push(make_rollout(rid, g, "tenant_preempt", 7, reward));
            rid += 1;
        }
    }

    let mut sampler_orig = GrpoStreamSampler::new();
    sampler_orig.ingest_rollouts(all_records.clone()).unwrap();
    // Flush half to cold, leave half in hot!
    let mut sampler_mixed = GrpoStreamSampler::new();
    sampler_mixed
        .ingest_batch(ColdRolloutBatch::from_records(&all_records[..1600]).unwrap())
        .unwrap();
    sampler_mixed
        .ingest_rollouts(all_records[1600..].iter().cloned())
        .unwrap();

    let cfg = GrpoSamplerConfig::new("tenant_preempt", GROUP_SIZE, 5)
        .with_min_policy_version(5)
        .with_pad_token_id(-1)
        .with_cursor_signing_key(signing_key);

    // 1. Uninterrupted baseline run on rank 3 (400 / 8 = 50 groups -> 10 micro-batches).
    let (uninterrupted, _) = sampler_orig
        .sample_rank_batches(&cfg, RANK, WORLD_SIZE, EPOCH, SEED)
        .unwrap();
    assert_eq!(uninterrupted.len(), 10);

    // 2. Consume 40% (first 4 micro-batches), serialize `TDBCUR01` cursor, simulate crash!
    let pre_batches = uninterrupted[..4].to_vec();
    let cursor_token = pre_batches.last().unwrap().cursor_token.clone();
    assert!(
        cursor_token.starts_with("TDBCUR01."),
        "unexpected cursor prefix: {cursor_token}"
    );
    let decoded_cursor =
        DistributedStreamCursor::decode_token(&cursor_token, Some(&signing_key)).unwrap();
    assert_eq!(decoded_cursor.rank, RANK);
    assert_eq!(decoded_cursor.world_size, WORLD_SIZE);
    assert_eq!(decoded_cursor.epoch, EPOCH);
    assert_eq!(decoded_cursor.seq_cursor, 4);
    assert_eq!(decoded_cursor.groups_consumed, 20);

    // Drop original sampler; recreate from scratch with REVERSED ingestion order and cold flush!
    drop(sampler_orig);
    let mut sampler_recovered = GrpoStreamSampler::new();
    let reversed: Vec<GrpoRolloutRecord> = all_records.iter().rev().cloned().collect();
    sampler_recovered.ingest_rollouts(reversed[..2000].iter().cloned()).unwrap();
    sampler_recovered.flush_hot_to_cold().unwrap();
    sampler_recovered.ingest_rollouts(reversed[2000..].iter().cloned()).unwrap();

    // 3. Resume from `TDBCUR01` cursor -> concatenated pre+post MUST match uninterrupted BIT-FOR-BIT!
    let (post_batches, _) = sampler_recovered
        .resume_rank_batches_from_token(&cfg, &cursor_token)
        .unwrap();
    assert_eq!(post_batches.len(), 6);
    assert_eq!(post_batches[0].batch_seq, 4);
    assert_eq!(post_batches.last().unwrap().batch_seq, 9);

    let mut combined = pre_batches;
    combined.extend(post_batches);
    assert_grpo_batches_bit_exact(&uninterrupted, &combined);

    // Also verify mixed-tier sampler matches uninterrupted bit-for-bit.
    let (mixed_batches, _) = sampler_mixed
        .sample_rank_batches(&cfg, RANK, WORLD_SIZE, EPOCH, SEED)
        .unwrap();
    assert_grpo_batches_bit_exact(&uninterrupted, &mixed_batches);

    // Resuming from the final cursor yields 0 remaining batches cleanly.
    let final_token = &uninterrupted.last().unwrap().cursor_token;
    let (eof_batches, _) = sampler_recovered
        .resume_rank_batches_from_token(&cfg, final_token)
        .unwrap();
    assert!(eof_batches.is_empty());

    // 4. Adversarial tamper & cross-tenant rejection tests on `TDBCUR01`.
    let mut bad_payload = cursor_token.clone().into_bytes();
    bad_payload[12] = if bad_payload[12] == b'A' { b'B' } else { b'A' };
    assert!(matches!(
        DistributedStreamCursor::decode_token(
            std::str::from_utf8(&bad_payload).unwrap(),
            Some(&signing_key)
        ),
        Err(DbError::Corruption(_))
    ));

    // Flip 1 hex nibble in HMAC-SHA256 tag -> PermissionDenied!
    let mut bad_hmac = cursor_token.clone().into_bytes();
    let last_idx = bad_hmac.len() - 1;
    bad_hmac[last_idx] = if bad_hmac[last_idx] == b'0' { b'1' } else { b'0' };
    assert!(matches!(
        DistributedStreamCursor::decode_token(
            std::str::from_utf8(&bad_hmac).unwrap(),
            Some(&signing_key)
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // Unsigned cursor rejected when signing key is enforced!
    let unsigned_token = decoded_cursor.encode_token(None);
    assert!(matches!(
        sampler_recovered.resume_rank_batches_from_token(&cfg, &unsigned_token),
        Err(DbError::PermissionDenied(_))
    ));

    // Cross-tenant cursor replay rejected with PermissionDenied!
    let other_tenant_cfg = GrpoSamplerConfig::new("other_tenant", GROUP_SIZE, 5)
        .with_min_policy_version(5)
        .with_cursor_signing_key(signing_key);
    assert!(matches!(
        sampler_recovered.resume_rank_batches_from_token(&other_tenant_cfg, &cursor_token),
        Err(DbError::PermissionDenied(_))
    ));
}

#[test]
fn test_05_tdbdl1_wire_framing_arrow_recordbatch_roundtrip_and_crc_tamper() {
    let mut sampler = GrpoStreamSampler::new();
    let mut rid = 1u64;
    for g in 0..24u64 {
        for k in 0..4usize {
            let reward = (k as f32) * 0.3;
            sampler
                .ingest_rollout(make_rollout(rid, g, "tenant_wire", 3, reward))
                .unwrap();
            rid += 1;
        }
    }
    let cfg = GrpoSamplerConfig::new("tenant_wire", 4, 4)
        .with_min_policy_version(3)
        .with_pad_token_id(-100);

    let (wire_stream, batches) = sampler.stream_rank_to_tdbdl1(&cfg, 0, 2, 7, 1337).unwrap();
    assert_eq!(batches.len(), 3);

    // 1. Multi-frame stream decode + zero-copy aligned decode check.
    let decoded_frames = decode_dlpack_stream_frames(&wire_stream).unwrap();
    assert_eq!(decoded_frames.len(), batches.len());

    let first_len = next_dlpack_stream_frame_len(&wire_stream[..TDBDL1_HEADER_SIZE]).unwrap();
    let aligned_buf = Arc::new(AlignedTensorBuffer::from_bytes(&wire_stream[..first_len]).unwrap());
    let buf_base = aligned_buf.as_ptr() as usize;
    let buf_end = buf_base + aligned_buf.len();
    let zc_frame = decode_dlpack_stream_frame_aligned(aligned_buf).unwrap();
    assert_eq!(zc_frame.len(), 7);
    for (_, tensor) in &zc_frame.tensors {
        let addr = tensor.data_ptr() as usize;
        assert!(
            addr >= buf_base && addr < buf_end,
            "TDBDL1 tensor not zero-copy inside aligned buffer"
        );
        assert_eq!(addr % TENSOR_ALIGNMENT, 0, "TDBDL1 tensor not 64-byte aligned");
    }

    for (idx, (frame, expected)) in decoded_frames.iter().zip(batches.iter()).enumerate() {
        assert_eq!(frame.header.epoch, 7);
        assert_eq!(frame.header.rank, 0);
        assert_eq!(frame.header.world_size, 2);
        assert_eq!(frame.header.batch_seq, expected.batch_seq);
        assert_eq!(
            (frame.header.flags & TDBDL1_FLAG_FINAL_FRAME) != 0,
            idx + 1 == batches.len()
        );
        assert_eq!(frame.cursor_token.as_deref(), Some(expected.cursor_token.as_str()));
        assert_eq!(
            frame.get("token_ids").unwrap().as_bytes(),
            expected.packed.token_ids.as_slice()
        );
        assert_eq!(
            frame.get("attention_mask").unwrap().as_bytes(),
            expected.packed.attention_mask.as_slice()
        );
        assert_eq!(
            frame.get("rewards").unwrap().as_bytes(),
            expected.packed.rewards.as_slice()
        );
        assert_eq!(
            frame.get("advantages").unwrap().as_bytes(),
            expected.packed.advantages.as_slice()
        );
        assert_eq!(
            frame.get("prompt_group_ids").unwrap().as_bytes(),
            expected.packed.prompt_group_ids.as_slice()
        );
        assert_eq!(
            frame.get("rollout_ids").unwrap().as_u64_slice().unwrap(),
            expected.rollout_ids.as_slice()
        );
        assert_eq!(
            frame.get("policy_versions").unwrap().as_u64_slice().unwrap(),
            expected.policy_versions.as_slice()
        );
    }

    // 2. CRC32C tamper rejection across header, flags, cursor, payload, and truncation!
    let single_frame = batches[0].to_dlpack_stream_frame(false).unwrap();
    // Corrupt magic
    let mut bad_magic = single_frame.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_dlpack_stream_frame(&bad_magic),
        Err(DbError::Corruption(_))
    ));
    // Corrupt epoch in header
    let mut bad_hdr = single_frame.clone();
    bad_hdr[8] ^= 0x01;
    assert!(matches!(
        decode_dlpack_stream_frame(&bad_hdr),
        Err(DbError::Corruption(_))
    ));
    // Clear CRC flag
    let mut bad_flag = single_frame.clone();
    let orig_flags = u16::from_le_bytes([bad_flag[6], bad_flag[7]]);
    bad_flag[6..8].copy_from_slice(&(orig_flags & !TDBDL1_FLAG_CRC32C).to_le_bytes());
    assert!(matches!(
        decode_dlpack_stream_frame(&bad_flag),
        Err(DbError::Corruption(_))
    ));
    // Corrupt last payload byte
    let mut bad_payload = single_frame.clone();
    let last = bad_payload.len() - 1;
    bad_payload[last] ^= 0x40;
    assert!(matches!(
        decode_dlpack_stream_frame(&bad_payload),
        Err(DbError::Corruption(_))
    ));
    // Truncated frame
    assert!(matches!(
        decode_dlpack_stream_frame(&single_frame[..single_frame.len() - 8]),
        Err(DbError::Corruption(_))
    ));

    // Also test direct standalone encode_dlpack_stream_frame / decode_dlpack_stream_frame.
    let vals = [1.25f32, -2.5, 3.75, 4.0];
    let raw_f32: Vec<u8> = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
    let standalone = encode_dlpack_stream_frame(
        &[NamedTensorRef {
            name: "weights",
            dtype: DLDataType::f32(),
            shape: &[2, 2],
            bytes: &raw_f32,
        }],
        1,
        0,
        1,
        99,
        TDBDL1_FLAG_CRC32C,
        None,
    )
    .unwrap();
    let dec_standalone = decode_dlpack_stream_frame(&standalone).unwrap();
    assert_eq!(dec_standalone.get("weights").unwrap().as_f32_slice().unwrap(), &vals);

    // 3. Apache Arrow RecordBatch + Arrow IPC roundtrip for `GrpoMicroBatch`!
    for batch in &batches {
        let rb = pack_grpo_batch_to_arrow(batch).unwrap();
        assert_eq!(rb.num_rows(), batch.packed.batch_size);
        assert_eq!(rb.num_columns(), 7);
        assert_eq!(rb.schema().field(0).name(), "rollout_id");
        assert_eq!(rb.schema().field(0).data_type(), &DataType::UInt64);
        assert_eq!(rb.schema().field(5).name(), "reward");
        assert_eq!(rb.schema().field(5).data_type(), &DataType::Float32);
        assert_eq!(rb.schema().field(6).name(), "advantage");
        assert_eq!(rb.schema().field(6).data_type(), &DataType::Float32);

        let unpacked = unpack_grpo_batch_from_arrow(&rb, None).unwrap();
        assert_grpo_batches_bit_exact(std::slice::from_ref(batch), &[unpacked]);

        let ipc_bytes = grpo_batch_to_arrow_ipc(batch).unwrap();
        let from_ipc = grpo_batch_from_arrow_ipc(&ipc_bytes, None).unwrap();
        assert_grpo_batches_bit_exact(std::slice::from_ref(batch), &[from_ipc]);
    }
    drop(decoded_frames);
    drop(zc_frame);
    drop(dec_standalone);
    assert_eq!(active_dlpack_tensors(), 0);
}

#[test]
fn test_06_live_python_e2e_pytorch_grain_ray_against_rust_shm_and_tdbdl1() {
    let python_exe = if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else {
        panic!("python3 is required for live Rust->Python v1.10.0 E2E verification");
    };

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sdk_dir = manifest_dir.join("sdk").join("python");
    assert!(sdk_dir.join("trajectdb_dlpack.py").exists());

    // Build a real GRPO dataset in Rust (48 groups * G=4 = 192 rollouts -> 12 batches of 4 groups!).
    let mut sampler = GrpoStreamSampler::new();
    let mut rid = 1u64;
    for g in 0..48u64 {
        for k in 0..4usize {
            let reward = if k == 3 { 1.0 } else { (k as f32) * 0.25 };
            sampler
                .ingest_rollout(make_rollout(rid, 500 + g, "tenant_py", 12, reward))
                .unwrap();
            rid += 1;
        }
    }
    sampler.flush_hot_to_cold().unwrap();

    let cfg = GrpoSamplerConfig::new("tenant_py", 4, 4)
        .with_min_policy_version(12)
        .with_pad_token_id(-100);

    // 1. Export real `TDBDL1` binary stream file (12 GRPO micro-batches with `TDBCUR01` cursors).
    let (wire_bytes, expected_batches) = sampler.stream_rank_to_tdbdl1(&cfg, 0, 1, 4, 2026).unwrap();
    assert_eq!(expected_batches.len(), 12);
    let tdbdl1_path = unique_tmp_path("py_stream", "tdbdl1");
    let _tdbdl1_guard = TempPathGuard(tdbdl1_path.clone());
    fs::write(&tdbdl1_path, &wire_bytes).unwrap();

    // 2. Export real `TDBSHM01` POSIX `mmap` ring (first 6 GRPO micro-batches).
    let ring_path = unique_tmp_path("py_ring", "shm");
    let _ring_guard = TempPathGuard(ring_path.clone());
    {
        let mut prod = ShmTensorProducer::create(&ring_path, ShmRingConfig::new(8, 128 * 1024)).unwrap();
        for batch in &expected_batches[..6] {
            prod.push_grpo_batch(batch, Duration::from_secs(2)).unwrap();
        }
        prod.close();
    }

    // 3. Export a second `TDBSHM01` ring for Grain + Ray ring-source tests (6 batches).
    let ring_grain_path = unique_tmp_path("py_ring_grain", "shm");
    let _ring_grain_guard = TempPathGuard(ring_grain_path.clone());
    {
        let mut prod =
            ShmTensorProducer::create(&ring_grain_path, ShmRingConfig::new(8, 128 * 1024)).unwrap();
        for batch in &expected_batches[..6] {
            prod.push_grpo_batch(batch, Duration::from_secs(2)).unwrap();
        }
        prod.close();
    }

    let ring_ray_path = unique_tmp_path("py_ring_ray", "shm");
    let _ring_ray_guard = TempPathGuard(ring_ray_path.clone());
    {
        let mut prod =
            ShmTensorProducer::create(&ring_ray_path, ShmRingConfig::new(8, 128 * 1024)).unwrap();
        for batch in &expected_batches[..6] {
            prod.push_grpo_batch(batch, Duration::from_secs(2)).unwrap();
        }
        prod.close();
    }

    let py_script = r#"
import ctypes
import gc
import http.server
import json
import math
import struct
import sys
import threading

sys.path.insert(0, sys.argv[1])
ring_path = sys.argv[2]
tdbdl1_path = sys.argv[3]
ring_grain_path = sys.argv[4]
ring_ray_path = sys.argv[5]

import trajectdb_dlpack as td

# ── 1. TrajectDbRlvrIterableDataset over real Rust TDBSHM01 mmap ring ──────────────────────────
ds_shm = td.TrajectDbRlvrIterableDataset(ring_path=ring_path, rank=0, world_size=1, epoch=4, tenant_id="tenant_py")
shm_seqs = []
shm_rollouts = []
for batch in ds_shm:
    with batch:
        assert set(batch.keys()) == {
            "token_ids", "attention_mask", "rewards", "advantages",
            "prompt_group_ids", "rollout_ids", "policy_versions"
        }
        shm_seqs.append(batch.batch_seq)
        rids = batch["rollout_ids"].read_flat()
        advs = batch["advantages"].read_flat()
        assert len(rids) == 16
        # Verify zero-copy 64-byte alignment + DLPack v1.0 versioned capsule lifecycle!
        v_adv = batch["advantages"]
        assert v_adv.data_ptr % 64 == 0
        cap = v_adv.__dlpack__(max_version=(1, 0))
        consumed = td.consume_dlpack_capsule(cap)
        assert consumed["data_ptr"] == v_adv.data_ptr
        assert consumed["version"] == (1, 0)
        del cap
        consumed["release"]()
        # Check GRPO group mean ≈ 0 across each group of 4!
        for g in range(4):
            g_adv = advs[g * 4 : (g + 1) * 4]
            assert abs(sum(g_adv) / 4.0) < 1e-5
        shm_rollouts.extend(rids)

assert shm_seqs == [0, 1, 2, 3, 4, 5], f"unexpected shm_seqs: {shm_seqs}"
assert len(set(shm_rollouts)) == 96
assert td.active_dlpack_exports() == 0

# ── 2. TrajectDbRlvrIterableDataset over Rust TDBDL1 stream + state_dict preemption resume ───────
with open(tdbdl1_path, "rb") as f:
    raw_tdbdl1 = f.read()

ds_full = td.TrajectDbRlvrIterableDataset(stream_bytes=raw_tdbdl1, rank=0, world_size=1, epoch=4, tenant_id="tenant_py")
full_seqs = []
full_rids = []
for batch in ds_full:
    with batch:
        assert batch.cursor_token is not None and batch.cursor_token.startswith("TDBCUR01.")
        parsed_cur = td.verify_cursor_token(batch.cursor_token)
        assert parsed_cur["tenant_id"] == "tenant_py"
        assert parsed_cur["seq_cursor"] == batch.batch_seq + 1
        assert batch["token_ids"].data_ptr % 64 == 0
        # Verify zero-copy DLPack export from TdbdlTensorView!
        cap = batch["rewards"].__dlpack__(max_version=(1, 0))
        c = td.consume_dlpack_capsule(cap)
        assert c["data_ptr"] == batch["rewards"].data_ptr
        del cap
        c["release"]()
        full_seqs.append(batch.batch_seq)
        full_rids.extend(batch["rollout_ids"].read_flat())

assert full_seqs == list(range(12))
assert len(set(full_rids)) == 192

# Preempt after 5 batches, checkpoint state_dict(), recreate dataset, load_state_dict(), resume!
ds_part1 = td.TrajectDbRlvrIterableDataset(endpoint=tdbdl1_path, rank=0, world_size=1, epoch=4, tenant_id="tenant_py")
pre_seqs = []
pre_rids = []
for batch in ds_part1:
    with batch:
        pre_seqs.append(batch.batch_seq)
        pre_rids.extend(batch["rollout_ids"].read_flat())
        if len(pre_seqs) == 5:
            break

saved_state = ds_part1.state_dict()
assert saved_state["last_batch_seq"] == 4
assert saved_state["batches_yielded"] == 5
assert saved_state["cursor"].startswith("TDBCUR01.")

ds_part2 = td.TrajectDbRlvrIterableDataset(endpoint=tdbdl1_path, rank=0, world_size=1, epoch=4, tenant_id="tenant_py")
ds_part2.load_state_dict(saved_state)
post_seqs = []
post_rids = []
for batch in ds_part2:
    with batch:
        post_seqs.append(batch.batch_seq)
        post_rids.extend(batch["rollout_ids"].read_flat())

assert pre_seqs + post_seqs == full_seqs
assert pre_rids + post_rids == full_rids

# Multi-worker DataLoader sharding check (4 workers across 12 TDBDL1 frames -> 0 dup, 0 drop)
worker_seqs = []
for wid in range(4):
    w_ds = td.TrajectDbRlvrIterableDataset(
        stream_bytes=raw_tdbdl1,
        rank=0,
        world_size=1,
        _worker_info_override=(wid, 4),
    )
    for b in w_ds:
        with b:
            worker_seqs.append(b.batch_seq)
assert sorted(worker_seqs) == list(range(12))

# ── 3. Live HTTP streaming TDBDL1 endpoint + live update_priorities() POST + NaN rejection ───────
received_prios = []
received_queries = []

class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        received_queries.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(raw_tdbdl1)))
        self.end_headers()
        self.wfile.write(raw_tdbdl1)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        received_prios.append(body)
        resp = json.dumps({"ok": True, "updated": len(body["sample_ids"])}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
port = server.server_address[1]
srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
srv_thread.start()
try:
    ds_http = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/v1/rlvr/stream",
        rank=0,
        world_size=1,
        epoch=4,
        tenant_id="tenant_py",
    )
    http_seqs = []
    for b in ds_http:
        with b:
            http_seqs.append(b.batch_seq)
    assert http_seqs == list(range(12))
    assert len(received_queries) == 1 and "tenant_id=tenant_py" in received_queries[0]

    # Live PER priority feedback over HTTP POST!
    upd_res = ds_http.update_priorities([1, 2, 3], [4.5, 0.25, 9.0])
    assert upd_res["ok"] is True and upd_res["updated"] == 3
    assert received_prios[0]["sample_ids"] == [1, 2, 3]
    assert received_prios[0]["priorities"] == [4.5, 0.25, 9.0]

    # Fail-closed NaN / negative / Inf priority rejection!
    for bad_p in (float("nan"), float("inf"), -0.5):
        try:
            ds_http.update_priorities([1], [bad_p])
            raise AssertionError(f"expected ValueError for {bad_p}")
        except ValueError:
            pass
finally:
    server.shutdown()
    server.server_close()

# ── 4. TrajectDbGrainSource (JAX Grain RandomAccessDataSource + get_state/set_state) ───────────
grain_src = td.TrajectDbGrainSource(stream_path=tdbdl1_path, epoch=4)
assert len(grain_src) == 12
b_last = grain_src[-1]
assert b_last.batch_seq == 11 and b_last.is_final
assert b_last["advantages"].data_ptr % 64 == 0
cap_g = b_last["advantages"].__dlpack__(max_version=(1, 0))
cg = td.consume_dlpack_capsule(cap_g)
assert cg["data_ptr"] == b_last["advantages"].data_ptr
del cap_g
cg["release"]()
b_last.release()

# Checkpoint iteration halfway via get_state() / set_state()
grain_first5 = []
for _ in range(5):
    b = next(grain_src)
    grain_first5.append(b.batch_seq)
    b.release()
g_state = grain_src.get_state()
assert g_state["index"] == 5

grain_restored = td.TrajectDbGrainSource(stream_path=tdbdl1_path, epoch=4)
grain_restored.set_state(g_state)
grain_rest7 = []
for b in grain_restored:
    grain_rest7.append(b.batch_seq)
    b.release()
assert grain_first5 + grain_rest7 == list(range(12))

# Grain source backed by TDBSHM01 ring!
grain_shm = td.TrajectDbGrainSource(ring_path=ring_grain_path)
assert len(grain_shm) == 6
with grain_shm[3] as g3:
    assert g3.batch_seq == 3
    assert len(g3["rollout_ids"].read_flat()) == 16

# ── 5. TrajectDbRayDatasource (get_read_tasks(parallelism=4) -> 0 dup, 0 drop) ───────────────────
ray_ds = td.TrajectDbRayDatasource(stream_path=tdbdl1_path, epoch=4)
tasks = ray_ds.get_read_tasks(parallelism=4)
assert len(tasks) == 4
ray_seqs = []
ray_rids = []
for r, task in enumerate(tasks):
    assert task.metadata["rank"] == r
    assert task.metadata["world_size"] == 4
    assert task.metadata["num_blocks"] == 3
    for b in task():
        with b:
            ray_seqs.append(b.batch_seq)
            ray_rids.extend(b["rollout_ids"].read_flat())
assert sorted(ray_seqs) == list(range(12))
assert sorted(ray_rids) == sorted(full_rids)

# Ray datasource over TDBSHM01 ring with parallelism=3!
ray_shm = td.TrajectDbRayDatasource(ring_paths=ring_ray_path, epoch=4)
shm_tasks = ray_shm.get_read_tasks(parallelism=3)
assert len(shm_tasks) == 3
ray_shm_seqs = []
for r, t in enumerate(shm_tasks):
    assert t.metadata["rank"] == r and t.metadata["world_size"] == 3
    for b in t():
        with b:
            ray_shm_seqs.append(b.batch_seq)
assert sorted(ray_shm_seqs) == [0, 1, 2, 3, 4, 5]

# ── 6. Python TDBDL1 CRC32C tamper rejection & TDBCUR01 tamper rejection ─────────────────────────
corrupt_wire = bytearray(raw_tdbdl1)
corrupt_wire[70] ^= 0x01
try:
    td.decode_dlpack_stream_frame(corrupt_wire)
    raise AssertionError("expected ValueError on tampered TDBDL1 frame")
except ValueError as e:
    assert "CRC32C" in str(e)

bad_cur = saved_state["cursor"][:-1] + ("0" if saved_state["cursor"][-1] != "0" else "1")
try:
    td.verify_cursor_token(bad_cur)
    raise AssertionError("expected ValueError on tampered TDBCUR01 cursor")
except ValueError:
    pass

gc.collect()
assert td.active_dlpack_exports() == 0, f"leaked exports: {td.active_dlpack_exports()}"
print("PYTHON_V110_RLVR_CONNECTORS_E2E_OK")
"#;

    let output = Command::new(python_exe)
        .arg("-c")
        .arg(py_script)
        .arg(&sdk_dir)
        .arg(&ring_path)
        .arg(&tdbdl1_path)
        .arg(&ring_grain_path)
        .arg(&ring_ray_path)
        .output()
        .expect("failed to spawn python3");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Python v1.10.0 RLVR connectors E2E failed (status={}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("PYTHON_V110_RLVR_CONNECTORS_E2E_OK"),
        "missing success marker:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

#[test]
fn grpo_http_stream_paginates_above_64mib_with_cursor_and_max_batches() {
    use trajectdb::codec::json;
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::rl::RlSignal;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = std::env::temp_dir().join(format!(
        "tdb_grpo_http_page_{}_{}",
        std::process::id(),
        V110_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 31 groups * 8 rollouts * 31,000 token_ids * 9 B/token ~= 69.2 MB (> 64 MiB HTTP cap).
    let tokens: Vec<u32> = (0..31_000u32).map(|i| (i % 1000) + 1).collect();
    for g in 0..31u32 {
        for r in 0..8u32 {
            let mut tid_bytes = [0u8; 16];
            tid_bytes[0..4].copy_from_slice(&g.to_be_bytes());
            tid_bytes[4..8].copy_from_slice(&r.to_be_bytes());
            let sig = RlSignal {
                signal_id: format!("sig_g{g}_r{r}"),
                trace_id: TraceId(tid_bytes),
                rollout_group_id: format!("grp_{g:03}"),
                generation_id: "gen_1".into(),
                policy_version: 1,
                outcome_reward: Some(if r < 4 { 1.0 } else { 0.0 }),
                token_ids: tokens.clone(),
                ..RlSignal::default()
            };
            db.put_rl_signal_for_tenant("*", sig).unwrap();
        }
    }

    // Positive control: world_size=2 fits in one response per rank with X-TrajectDB-Has-More: false.
    for rank in 0..2 {
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/training/grpo/stream".into(),
                query: format!(
                    "tenant_id=*&rank={rank}&world_size=2&batch_size=4&format=tdbdl1"
                ),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(resp.status, 200, "world_size=2 rank {rank} control must succeed");
        let has_more = resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-trajectdb-has-more"))
            .map(|(_, v)| v.as_str());
        assert_eq!(has_more, Some("false"));
    }

    // Trigger: world_size=1 exceeds 64 MiB total; must paginate cleanly with 200 + cursor
    // across both batch_size=4 and batch_size=1 without dropping batches or returning 413.
    for batch_size in [4usize, 1usize] {
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        // Without explicit pagination opt-in (`paginate=1` / `X-TrajectDB-Paginate: 1` /
        // `max_batches`), an over-64-MiB stream must keep returning HTTP 413 so legacy clients
        // never silently train on only page 1.
        let legacy_resp = handle_request(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/training/grpo/stream".into(),
                query: format!(
                    "tenant_id=*&rank=0&world_size=1&batch_size={batch_size}&format=tdbdl1"
                ),
                headers: HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(
            legacy_resp.status,
            413,
            "non-paginated stream > 64 MiB (batch_size={batch_size}) must return 413, got {}: {}",
            legacy_resp.status,
            String::from_utf8_lossy(&legacy_resp.body)
        );

        let mut total_rollouts = 0usize;
        let mut seen_seqs = BTreeSet::new();
        loop {
            pages += 1;
            assert!(pages <= 32, "too many pages for batch_size={batch_size}");
            let mut query = format!(
                "tenant_id=*&rank=0&world_size=1&batch_size={batch_size}&paginate=1&format=tdbdl1"
            );
            if let Some(ref cur) = cursor {
                query.push_str(&format!("&cursor={cur}"));
            }
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "GET".into(),
                    path: "/api/v1/training/grpo/stream".into(),
                    query,
                    headers: HashMap::new(),
                    body: Vec::new(),
                },
            );
            assert_eq!(
                resp.status,
                200,
                "batch_size={batch_size} page {pages} must return 200, not 413: {}",
                String::from_utf8_lossy(&resp.body)
            );
            assert!(
                resp.body.len() <= 64 * 1024 * 1024,
                "page {pages} exceeded 64 MiB wire cap"
            );
            let frames = decode_dlpack_stream_frames(&resp.body).unwrap();
            assert!(!frames.is_empty(), "page {pages} must carry >= 1 frame");
            let mut saw_final = false;
            for f in &frames {
                assert!(
                    seen_seqs.insert(f.header.batch_seq),
                    "duplicate batch_seq {} across pages",
                    f.header.batch_seq
                );
                let (_, tok_tensor) = f.tensors.iter().find(|(n, _)| n == "token_ids").unwrap();
                total_rollouts += tok_tensor.shape()[0] as usize;
                if (f.header.flags & TDBDL1_FLAG_FINAL_FRAME) != 0 {
                    saw_final = true;
                }
            }
            let has_more_hdr = resp
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-trajectdb-has-more"))
                .map(|(_, v)| v.as_str());
            let next_cur = resp
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-trajectdb-cursor"))
                .map(|(_, v)| v.clone());
            if saw_final {
                assert_eq!(has_more_hdr, Some("false"));
                break;
            }
            assert_eq!(has_more_hdr, Some("true"));
            assert!(
                next_cur.is_some(),
                "non-final page {pages} must return X-TrajectDB-Cursor"
            );
            assert_ne!(next_cur, cursor, "cursor must advance between pages");
            cursor = next_cur;
        }
        assert!(pages >= 2, "69.2 MB stream must span >= 2 pages (batch_size={batch_size})");
        assert_eq!(
            total_rollouts,
            31 * 8,
            "paginated stream must deliver all 248 rollouts with zero loss (batch_size={batch_size})"
        );
    }

    // Explicit max_batches on GET and POST, plus 400 on invalid max_batches=0.
    let bad_mb = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/training/grpo/stream".into(),
            query: "tenant_id=*&rank=0&world_size=1&batch_size=4&max_batches=0&format=tdbdl1"
                .into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(bad_mb.status, 400);

    let post_p1 = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/training/grpo/stream".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"tenant_id":"*","rank":0,"world_size":1,"batch_size":4,"max_batches":2,"format":"tdbdl1"}"#.to_vec(),
        },
    );
    assert_eq!(post_p1.status, 200);
    let post_frames = decode_dlpack_stream_frames(&post_p1.body).unwrap();
    assert_eq!(post_frames.len(), 2, "POST max_batches=2 must emit 2 frames");
    assert_eq!(
        post_frames.last().unwrap().header.flags & TDBDL1_FLAG_FINAL_FRAME,
        0,
        "non-final max_batches page must not set FINAL_FRAME"
    );

    // Single frame > 64 MiB (batch_size=30 groups = 240 rollouts * 31,000 * 9 B ~= 67.0 MB + overhead > 64 MiB)
    // must still fail cleanly with 413.
    let single_too_big = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/training/grpo/stream".into(),
            query: "tenant_id=*&rank=0&world_size=1&batch_size=31&paginate=1&format=tdbdl1".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        single_too_big.status, 413,
        "single frame exceeding 64 MiB must still return 413 even when paginate=1"
    );
    let single_err_txt = String::from_utf8_lossy(&single_too_big.body);
    assert!(
        single_err_txt.contains("single GRPO micro-batch frame exceeds"),
        "single-frame 413 must report single-frame cap error, got: {single_err_txt}"
    );

    // JSON format with max_batches=2 paginates cleanly (200 + has_more + cursor_token).
    let json_resp = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/training/grpo/stream".into(),
            query: "tenant_id=*&rank=0&world_size=1&batch_size=4&max_batches=2&format=json".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(json_resp.status, 200, "JSON stream must paginate with 200, not 413");
    let jv = json::parse(std::str::from_utf8(&json_resp.body).unwrap()).unwrap();
    assert_eq!(jv.get("has_more").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(jv.get("batch_count").and_then(|v| v.as_i64()), Some(2));
    assert!(
        jv.get("cursor_token")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty()),
        "JSON page must return non-empty cursor_token"
    );

    // Python SDK TrajectIterableDataset multi-page HTTP iteration (both TDBDL1 and JSON).
    let small_dir = std::env::temp_dir().join(format!(
        "tdb_grpo_http_py_{}_{}",
        std::process::id(),
        V110_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&small_dir);
    let small_db = TrajectDb::open(DbConfig::new(&small_dir)).unwrap();
    for g in 0..6u32 {
        for r in 0..4u32 {
            let mut tid_bytes = [0u8; 16];
            tid_bytes[0..4].copy_from_slice(&g.to_be_bytes());
            tid_bytes[4..8].copy_from_slice(&r.to_be_bytes());
            small_db
                .put_rl_signal_for_tenant(
                    "*",
                    RlSignal {
                        signal_id: format!("py_sig_{g}_{r}"),
                        trace_id: TraceId(tid_bytes),
                        rollout_group_id: format!("py_grp_{g:02}"),
                        generation_id: "g1".into(),
                        policy_version: 1,
                        outcome_reward: Some(if r < 2 { 1.0 } else { 0.0 }),
                        token_ids: vec![11, 22, 33, 44],
                        ..RlSignal::default()
                    },
                )
                .unwrap();
        }
    }
    // Collect exact 3 binary pages + 3 JSON pages (batch_size=1, max_batches=2 -> 6 total batches).
    let page_dir = small_dir.join("pages");
    fs::create_dir_all(&page_dir).unwrap();
    for fmt in ["tdbdl1", "json"] {
        let mut cur: Option<String> = None;
        let mut p_idx = 0usize;
        loop {
            let mut q = format!(
                "tenant_id=*&rank=0&world_size=1&batch_size=1&max_batches=2&format={fmt}"
            );
            if let Some(ref c) = cur {
                q.push_str(&format!("&cursor={c}"));
            }
            let r = handle_request(
                &small_db,
                &HttpRequest {
                    method: "GET".into(),
                    path: "/api/v1/training/grpo/stream".into(),
                    query: q,
                    headers: HashMap::new(),
                    body: Vec::new(),
                },
            );
            assert_eq!(r.status, 200);
            let next_cur = r
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-trajectdb-cursor"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let has_more = r
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-trajectdb-has-more"))
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "false".into());
            fs::write(page_dir.join(format!("{fmt}_{p_idx}.body")), &r.body).unwrap();
            fs::write(
                page_dir.join(format!("{fmt}_{p_idx}.meta")),
                format!("{}\n{}\n{}\n", cur.as_deref().unwrap_or(""), next_cur, has_more),
            )
            .unwrap();
            p_idx += 1;
            if has_more != "true" {
                break;
            }
            cur = Some(next_cur);
        }
        assert_eq!(p_idx, 3, "6 batches with max_batches=2 must take 3 pages for {fmt}");
    }

    if Command::new("python3").arg("--version").output().is_ok() {
        let python_exe = "python3";
        let sdk_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("sdk/python");
        let py_script = r#"
import http.server, os, sys, threading, urllib.parse
sdk_dir, page_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, sdk_dir)
import trajectdb_dlpack as td

pages = {"tdbdl1": {}, "json": {}}
for fmt in ("tdbdl1", "json"):
    for idx in range(3):
        meta = open(os.path.join(page_dir, f"{fmt}_{idx}.meta"), "r").read().splitlines()
        req_cur, next_cur, has_more = meta[0], meta[1], meta[2]
        body = open(os.path.join(page_dir, f"{fmt}_{idx}.body"), "rb").read()
        pages[fmt][req_cur] = (body, next_cur, has_more)

req_counts = {"tdbdl1": 0, "json": 0}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(parsed.query))
        assert q.get("paginate") == "1", f"expected paginate=1 opt-in, got {q}"
        assert self.headers.get("X-TrajectDB-Paginate") == "1", "missing X-TrajectDB-Paginate header"
        assert "cursor_token" not in q, f"stale cursor_token must be stripped from paginated requests: {q}"
        mode = q.get("mode", "")
        if mode == "concat_tdbdl1":
            # Two joined rank exports (batch_seq 0,1 followed by 0,1) in one final response.
            b0 = pages["tdbdl1"][""][0]
            body = b0 + b0
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-TrajectDB-Has-More", "false")
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "concat_tdbdl1_static":
            # Static-file style HTTP response (no X-TrajectDB-Has-More header, two joined final rank exports).
            b_final = open(os.path.join(page_dir, "tdbdl1_2.body"), "rb").read()
            body = b_final + b_final
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "concat_json":
            import json as _json
            body = _json.dumps([
                {"batch_seq": 0, "rank": 0},
                {"batch_seq": 1, "rank": 0},
                {"batch_seq": 0, "rank": 1},
                {"batch_seq": 1, "rank": 1},
            ]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-TrajectDB-Has-More", "false")
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "tdbdl1_missing_cursor":
            # Strip cursor tokens by sending a non-final page with has_more=true and no cursor header,
            # repeating the exact same cursor when queried again.
            body = pages["tdbdl1"][""][0]
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-TrajectDB-Has-More", "true")
            self.end_headers()
            self.wfile.write(body)
            return
        if mode == "json_missing_cursor":
            import json as _json
            body = _json.dumps({
                "batches": [{"batch_seq": 0}, {"batch_seq": 1}],
                "has_more": True,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-TrajectDB-Has-More", "true")
            self.end_headers()
            self.wfile.write(body)
            return
        fmt = q.get("format", "tdbdl1")
        cur = q.get("cursor", "")
        req_counts[fmt] += 1
        body, next_cur, has_more = pages[fmt][cur]
        self.send_response(200)
        ctype = "application/octet-stream" if fmt == "tdbdl1" else "application/json"
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-TrajectDB-Has-More", has_more)
        if next_cur:
            self.send_header("X-TrajectDB-Cursor", next_cur)
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    ds_bin = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?format=tdbdl1",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    bin_seqs = []
    for b in ds_bin:
        bin_seqs.append(b.batch_seq)
        b.release()
    assert bin_seqs == [0, 1, 2, 3, 4, 5], f"tdbdl1 seqs mismatch: {bin_seqs}"
    assert req_counts["tdbdl1"] == 3, f"expected 3 tdbdl1 HTTP pages, got {req_counts['tdbdl1']}"

    ds_json = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?format=json",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    json_seqs = [rec["batch_seq"] for rec in ds_json]
    assert json_seqs == [0, 1, 2, 3, 4, 5], f"json seqs mismatch: {json_seqs}"
    assert req_counts["json"] == 3, f"expected 3 json HTTP pages, got {req_counts['json']}"

    # Resuming via ?cursor_token=<token> must advance past page 1 without looping on cursor_token.
    page1_next = open(os.path.join(page_dir, "json_0.meta"), "r").read().splitlines()[1]
    assert page1_next, "expected non-empty page 1 cursor"
    req_counts["json"] = 0
    ds_resume = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?format=json&cursor_token={urllib.parse.quote(page1_next)}",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    resume_seqs = [rec["batch_seq"] for rec in ds_resume]
    assert resume_seqs == [2, 3, 4, 5], f"cursor_token resume seqs mismatch: {resume_seqs}"
    assert req_counts["json"] == 2, f"expected 2 resume pages, got {req_counts['json']}"

    # Concatenated multi-rank TDBDL1 and JSON exports in one response must not drop batches
    # whose batch_seq resets to 0 within the same page.
    ds_concat_bin = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?mode=concat_tdbdl1",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    concat_bin_seqs = []
    for b in ds_concat_bin:
        concat_bin_seqs.append(b.batch_seq)
        b.release()
    assert concat_bin_seqs == [0, 1, 0, 1], f"concatenated tdbdl1 dropped batches: {concat_bin_seqs}"

    ds_concat_static = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?mode=concat_tdbdl1_static",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    concat_static_seqs = []
    for b in ds_concat_static:
        concat_static_seqs.append(b.batch_seq)
        b.release()
    assert concat_static_seqs == [4, 5, 4, 5], f"static concatenated tdbdl1 dropped batches: {concat_static_seqs}"

    ds_concat_json = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?mode=concat_json",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    concat_json_seqs = [rec["batch_seq"] for rec in ds_concat_json]
    assert concat_json_seqs == [0, 1, 0, 1], f"concatenated json dropped batches: {concat_json_seqs}"

    # When has_more=true without a new cursor (JSON or TDBDL1), raise RuntimeError instead of silently ending.
    ds_json_err = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?mode=json_missing_cursor",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    try:
        list(ds_json_err)
        raise AssertionError("expected RuntimeError when JSON has_more=true lacks cursor")
    except RuntimeError:
        pass

    ds_bin_err = td.TrajectDbRlvrIterableDataset(
        endpoint=f"http://127.0.0.1:{port}/api/v1/training/grpo/stream?mode=tdbdl1_missing_cursor",
        tenant_id="*",
        rank=0,
        world_size=1,
        epoch=0,
        framework=None,
    )
    try:
        for b in ds_bin_err:
            b.release()
        raise AssertionError("expected RuntimeError when TDBDL1 has_more=true repeats stale cursor")
    except RuntimeError:
        pass
    print("PYTHON_GRPO_HTTP_MULTIPAGE_OK")
finally:
    srv.shutdown()
"#;
        let out = Command::new(python_exe)
            .arg("-c")
            .arg(py_script)
            .arg(&sdk_dir)
            .arg(&page_dir)
            .output()
            .expect("spawn python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("PYTHON_GRPO_HTTP_MULTIPAGE_OK"),
            "Python GRPO HTTP multi-page test failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        );
    } else {
        crate::require::require_or_skip(
            crate::require::Capability::Python3,
            "Python GRPO HTTP multi-page test requires python3",
        );
    }

    drop(small_db);
    let _ = fs::remove_dir_all(&small_dir);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
