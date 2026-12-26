//! Consolidated integration test harness: cluster, Raft, coordinator, DST, and CDC suites.

mod cluster_http_common;
#[path = "support/ports.rs"]
mod ports;
#[path = "support/postgres.rs"]
mod postgres_fixture;
#[path = "support/raft_snapshot.rs"]
mod raft_snapshot;
#[path = "support/require.rs"]
mod require;

#[path = "distributed_cluster.rs"]
mod distributed_cluster;
#[path = "dst_fault_injection.rs"]
mod dst_fault_injection;
#[path = "e2e_apply_level_2_adoption.rs"]
mod e2e_apply_level_2_adoption;
#[path = "e2e_apply_level_3_rolling_upgrade.rs"]
mod e2e_apply_level_3_rolling_upgrade;
#[path = "e2e_compaction_limits_and_apply_parity.rs"]
mod e2e_compaction_limits_and_apply_parity;
#[path = "e2e_multiraft_legacy_alter_action_index.rs"]
mod e2e_multiraft_legacy_alter_action_index;
#[path = "e2e_cdc_live_tra250.rs"]
mod e2e_cdc_live_tra250;
#[path = "e2e_cdc_live_tra251.rs"]
mod e2e_cdc_live_tra251;
#[path = "e2e_cdc_live_tra252.rs"]
mod e2e_cdc_live_tra252;
#[path = "e2e_cdc_live_tra253.rs"]
mod e2e_cdc_live_tra253;
#[path = "e2e_cdc_live_tra254.rs"]
mod e2e_cdc_live_tra254;
#[path = "e2e_cdc_live_tra373.rs"]
mod e2e_cdc_live_tra373;
#[path = "e2e_cdc_live_tra92.rs"]
mod e2e_cdc_live_tra92;
#[path = "e2e_cdc_live_tra94.rs"]
mod e2e_cdc_live_tra94;
#[path = "e2e_cluster_bench_node_metrics.rs"]
mod e2e_cluster_bench_node_metrics;
// Compiles examples/multinode_cluster_bench.rs, which requires the `full` feature.
#[cfg(feature = "full")]
#[path = "e2e_cluster_bench_require_uncached.rs"]
mod e2e_cluster_bench_require_uncached;
#[path = "e2e_coordinator_distributed_agg_merge.rs"]
mod e2e_coordinator_distributed_agg_merge;
#[path = "e2e_coordinator_limit_by_array_agg_nulls.rs"]
mod e2e_coordinator_limit_by_array_agg_nulls;
#[path = "e2e_geo_residency_and_wan_lww_convergence.rs"]
mod e2e_geo_residency_and_wan_lww_convergence;
#[path = "e2e_mixed_version_matrix.rs"]
mod e2e_mixed_version_matrix;
#[path = "e2e_multiraft_analyze_table_rls.rs"]
mod e2e_multiraft_analyze_table_rls;
#[path = "e2e_multiraft_apply_hydration_and_cold_halt.rs"]
mod e2e_multiraft_apply_hydration_and_cold_halt;
#[path = "e2e_multiraft_shard_snapshot_keyed_scope.rs"]
mod e2e_multiraft_shard_snapshot_keyed_scope;
#[path = "e2e_pg_mirror_metadata_column_collision.rs"]
mod e2e_pg_mirror_metadata_column_collision;
#[path = "e2e_pg_mirror_pub_filters_and_ddl_recovery.rs"]
mod e2e_pg_mirror_pub_filters_and_ddl_recovery;
#[path = "e2e_pg_mirror_streaming_throughput_and_wal_lag.rs"]
mod e2e_pg_mirror_streaming_throughput_and_wal_lag;
#[path = "e2e_tra100_multiraft_auth_before_decompression.rs"]
mod e2e_tra100_multiraft_auth_before_decompression;
#[path = "e2e_tra123_coordinator_clickhouse_funcs.rs"]
mod e2e_tra123_coordinator_clickhouse_funcs;
#[path = "e2e_tra14_multiraft_peer_auth.rs"]
mod e2e_tra14_multiraft_peer_auth;
#[path = "e2e_tra155_multiraft_wiring_and_transfer.rs"]
mod e2e_tra155_multiraft_wiring_and_transfer;
#[path = "e2e_tra15_keyed_snapshot.rs"]
mod e2e_tra15_keyed_snapshot;
#[path = "e2e_tra15_multiraft_replication.rs"]
mod e2e_tra15_multiraft_replication;
#[path = "e2e_tra202_coord_single_shard_offset.rs"]
mod e2e_tra202_coord_single_shard_offset;
#[path = "e2e_tra210_coord_multiline_from.rs"]
mod e2e_tra210_coord_multiline_from;
#[path = "e2e_tra211_migration_history.rs"]
mod e2e_tra211_migration_history;
#[path = "e2e_tra247_cdc_idempotency_reset.rs"]
mod e2e_tra247_cdc_idempotency_reset;
#[path = "e2e_tra248_cdc_readd_table.rs"]
mod e2e_tra248_cdc_readd_table;
#[path = "e2e_tra25_coord_cache_counter.rs"]
mod e2e_tra25_coord_cache_counter;
#[path = "e2e_tra27_automatic_span_split.rs"]
mod e2e_tra27_automatic_span_split;
#[path = "e2e_tra333_coord_consistent_row_shape.rs"]
mod e2e_tra333_coord_consistent_row_shape;
#[path = "e2e_mcp_2026_07_28_coordinator.rs"]
mod e2e_mcp_2026_07_28_coordinator;
#[path = "e2e_tra334_coord_route_parity.rs"]
mod e2e_tra334_coord_route_parity;
#[path = "e2e_tra352_coordinator_arrow_schema_merge.rs"]
mod e2e_tra352_coordinator_arrow_schema_merge;
#[path = "e2e_tra357_pass_pow_k_and_leaderboard.rs"]
mod e2e_tra357_pass_pow_k_and_leaderboard;
#[path = "e2e_tra396_raft_replay_granularity.rs"]
mod e2e_tra396_raft_replay_granularity;
#[path = "e2e_tra39_coord_query_cache_stale.rs"]
mod e2e_tra39_coord_query_cache_stale;
#[path = "e2e_tra62_multiraft_apply_divergence.rs"]
mod e2e_tra62_multiraft_apply_divergence;
#[path = "e2e_tra65_raft_term_overflow.rs"]
mod e2e_tra65_raft_term_overflow;
#[path = "e2e_tra67_columnar_regexp_replace.rs"]
mod e2e_tra67_columnar_regexp_replace;
#[path = "e2e_tra85_wan_replication_binary.rs"]
mod e2e_tra85_wan_replication_binary;
#[path = "e2e_v07_distributed_shuffle_and_hotspots.rs"]
mod e2e_v07_distributed_shuffle_and_hotspots;
#[path = "e2e_v07_multi_raft_failover.rs"]
mod e2e_v07_multi_raft_failover;
#[path = "e2e_v08_multiraft_cli_and_migration.rs"]
mod e2e_v08_multiraft_cli_and_migration;
#[path = "e2e_v104_40migrations_and_sharding.rs"]
mod e2e_v104_40migrations_and_sharding;
#[path = "e2e_v104_coordinator_dremel_full.rs"]
mod e2e_v104_coordinator_dremel_full;
#[path = "e2e_v111_dist_shuffle_spill.rs"]
mod e2e_v111_dist_shuffle_spill;
#[path = "e2e_v111_geo_wan_replication.rs"]
mod e2e_v111_geo_wan_replication;
#[path = "e2e_v111_redteam_fix_shuffle_split_helm.rs"]
mod e2e_v111_redteam_fix_shuffle_split_helm;
#[path = "e2e_v111_shard_split_rebalance.rs"]
mod e2e_v111_shard_split_rebalance;
#[path = "e2e_wan_geo_default_allow_and_policy_backfill.rs"]
mod e2e_wan_geo_default_allow_and_policy_backfill;
#[cfg(feature = "full")]
#[path = "e2e_v111_sql_engine_coordinator_integration.rs"]
mod e2e_v111_sql_engine_coordinator_integration;
#[path = "e2e_v120_pg_cdc_alien_hardening.rs"]
mod e2e_v120_pg_cdc_alien_hardening;
#[path = "e2e_v180_redteam_cluster_wal.rs"]
mod e2e_v180_redteam_cluster_wal;
#[path = "e2e_v181_lww_dedup_marker_and_replication.rs"]
mod e2e_v181_lww_dedup_marker_and_replication;
#[path = "e2e_partial_span_merge_and_raft_sql_insert.rs"]
mod e2e_partial_span_merge_and_raft_sql_insert;
#[path = "enterprise_protocols_cdc_rls.rs"]
mod enterprise_protocols_cdc_rls;
#[path = "e2e_derived_attrs_string_limit_by_and_coordinator.rs"]
mod e2e_derived_attrs_string_limit_by_and_coordinator;
#[path = "e2e_coordinator_cross_shard_dml_subquery.rs"]
mod e2e_coordinator_cross_shard_dml_subquery;
