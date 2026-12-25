//! Consolidated integration test harness: security, auth, RLS, TLS, compliance, and audit suites.

#[path = "support/ports.rs"]
mod ports;
#[path = "support/raft_snapshot.rs"]
mod raft_snapshot;
#[path = "support/require.rs"]
mod require;

#[path = "audit_configuration.rs"]
mod audit_configuration;
#[path = "audit_local.rs"]
mod audit_local;
#[path = "audit_recovery.rs"]
mod audit_recovery;
#[path = "audit_upgrade.rs"]
mod audit_upgrade;
#[path = "clickhouse_http_readonly_enforcement.rs"]
mod clickhouse_http_readonly_enforcement;
#[path = "e2e_compliance_strict_schema_and_shred.rs"]
mod e2e_compliance_strict_schema_and_shred;
#[path = "e2e_dictionary_access_control.rs"]
mod e2e_dictionary_access_control;
#[path = "e2e_gdpr_vacuum_purge_visibility.rs"]
mod e2e_gdpr_vacuum_purge_visibility;
#[path = "e2e_media_ingest_and_scoped_admin_rls.rs"]
mod e2e_media_ingest_and_scoped_admin_rls;
#[path = "e2e_role_rls_branch_blob_scoping.rs"]
mod e2e_role_rls_branch_blob_scoping;
#[cfg(feature = "full")]
#[path = "e2e_perf_compliance_sdk_regressions.rs"]
mod e2e_perf_compliance_sdk_regressions;
#[path = "e2e_prove_trace_index_lookup.rs"]
mod e2e_prove_trace_index_lookup;
#[path = "e2e_security_durability_cli.rs"]
mod e2e_security_durability_cli;
#[path = "e2e_shred_key_wal_coord_cache_and_score_rls.rs"]
mod e2e_shred_key_wal_coord_cache_and_score_rls;
#[path = "e2e_tra100_auth_before_decompression.rs"]
mod e2e_tra100_auth_before_decompression;
#[path = "e2e_tra13_span_lww_rls_isolation.rs"]
mod e2e_tra13_span_lww_rls_isolation;
#[path = "e2e_tra206_audit_outcomes.rs"]
mod e2e_tra206_audit_outcomes;
#[path = "e2e_tra206_audit_wires.rs"]
mod e2e_tra206_audit_wires;
#[path = "e2e_tra327_dlpack_multistep_signals.rs"]
mod e2e_tra327_dlpack_multistep_signals;
#[path = "e2e_tra332_dlpack_hydrated_token_ids.rs"]
mod e2e_tra332_dlpack_hydrated_token_ids;
#[path = "e2e_tra347_reader_audit_log.rs"]
mod e2e_tra347_reader_audit_log;
#[path = "e2e_tra368_matches_negation_prefix_tokenizer.rs"]
mod e2e_tra368_matches_negation_prefix_tokenizer;
#[path = "e2e_tra375_audit_logs_tail_scan.rs"]
mod e2e_tra375_audit_logs_tail_scan;
#[path = "e2e_tra376_reader_replica_metrics.rs"]
mod e2e_tra376_reader_replica_metrics;
#[path = "e2e_tra379_builtin_insert_tenant_scope.rs"]
mod e2e_tra379_builtin_insert_tenant_scope;
#[path = "e2e_tra380_prove_trace_after_mutation.rs"]
mod e2e_tra380_prove_trace_after_mutation;
#[path = "e2e_tra386_reader_refresh_roles_rls.rs"]
mod e2e_tra386_reader_refresh_roles_rls;
#[path = "e2e_tra393_ingest_auth_success_durable.rs"]
mod e2e_tra393_ingest_auth_success_durable;
#[path = "e2e_tra50_grpc_preauth_exhaustion.rs"]
mod e2e_tra50_grpc_preauth_exhaustion;
#[path = "e2e_tra72_siem_audit_anchoring.rs"]
mod e2e_tra72_siem_audit_anchoring;
#[path = "e2e_tra74_read_only_key_material.rs"]
mod e2e_tra74_read_only_key_material;
#[path = "e2e_v07_enterprise_security.rs"]
mod e2e_v07_enterprise_security;
#[path = "e2e_v08_claude_audit_fixes.rs"]
mod e2e_v08_claude_audit_fixes;
#[path = "e2e_v08_scale_and_security_hardening.rs"]
mod e2e_v08_scale_and_security_hardening;
#[path = "e2e_v10_deep_audit_hardening.rs"]
mod e2e_v10_deep_audit_hardening;
#[path = "e2e_v110_kms_kmip_tee.rs"]
mod e2e_v110_kms_kmip_tee;
#[path = "e2e_v110_pq_mldsa_ed25519_tls.rs"]
mod e2e_v110_pq_mldsa_ed25519_tls;
#[path = "e2e_v110_redteam_fix_crypto_kms_tee.rs"]
mod e2e_v110_redteam_fix_crypto_kms_tee;
#[cfg(feature = "full")]
#[path = "e2e_v110_redteam_fix_engine_track0_routes.rs"]
mod e2e_v110_redteam_fix_engine_track0_routes;
#[path = "e2e_v110_redteam_fix_video_spatial_rlvr.rs"]
mod e2e_v110_redteam_fix_video_spatial_rlvr;
#[path = "e2e_v110_track0_gdpr_cold_attach_lww.rs"]
mod e2e_v110_track0_gdpr_cold_attach_lww;
#[path = "e2e_v111_post_compliance_fuzz.rs"]
mod e2e_v111_post_compliance_fuzz;
#[cfg(feature = "full")]
#[path = "e2e_v111_redteam_fix_compliance_wave2.rs"]
mod e2e_v111_redteam_fix_compliance_wave2;
#[path = "e2e_v111_redteam_fix_geo_lake.rs"]
mod e2e_v111_redteam_fix_geo_lake;
#[path = "e2e_v111_redteam_fix_moat.rs"]
mod e2e_v111_redteam_fix_moat;
#[path = "e2e_v111_redteam_fix_streaming_cdc.rs"]
mod e2e_v111_redteam_fix_streaming_cdc;
#[path = "e2e_v112_redteam_fix_track1.rs"]
mod e2e_v112_redteam_fix_track1;
#[path = "e2e_v112_redteam_fix_track2.rs"]
mod e2e_v112_redteam_fix_track2;
#[path = "e2e_v112_redteam_fix_track3a.rs"]
mod e2e_v112_redteam_fix_track3a;
#[path = "e2e_v112_redteam_fix_track3b.rs"]
mod e2e_v112_redteam_fix_track3b;
#[path = "e2e_v112_redteam_fix_track3c_engine.rs"]
mod e2e_v112_redteam_fix_track3c_engine;
#[path = "e2e_v113_redteam_ctidx_fixes.rs"]
mod e2e_v113_redteam_ctidx_fixes;
#[path = "e2e_v118_grand_slam_redteam_clickbench_tpch.rs"]
mod e2e_v118_grand_slam_redteam_clickbench_tpch;
#[path = "e2e_v119_grand_slam_redteam_sql_json_vector.rs"]
mod e2e_v119_grand_slam_redteam_sql_json_vector;
#[path = "e2e_v124_tra_redteam_remediation.rs"]
mod e2e_v124_tra_redteam_remediation;
#[path = "e2e_v180_crypto_redteam_1.rs"]
mod e2e_v180_crypto_redteam_1;
#[path = "e2e_v180_crypto_redteam_2_ctseg_sql.rs"]
mod e2e_v180_crypto_redteam_2_ctseg_sql;
#[path = "e2e_v180_crypto_redteam_3_engine.rs"]
mod e2e_v180_crypto_redteam_3_engine;
#[path = "e2e_v180_encryption_columns_tde.rs"]
mod e2e_v180_encryption_columns_tde;
#[path = "e2e_v180_encryption_whole_db.rs"]
mod e2e_v180_encryption_whole_db;
#[path = "e2e_v180_redteam_query.rs"]
mod e2e_v180_redteam_query;
#[path = "e2e_v180_redteam_security.rs"]
mod e2e_v180_redteam_security;
#[path = "e2e_v180_redteam_storage.rs"]
mod e2e_v180_redteam_storage;
#[path = "e2e_v190_redteam_fix_engine_rbac_alerts.rs"]
mod e2e_v190_redteam_fix_engine_rbac_alerts;
#[path = "e2e_v190_redteam_fix_pq_dlpack_cow.rs"]
mod e2e_v190_redteam_fix_pq_dlpack_cow;
#[path = "e2e_v190_redteam_fix_robotics_codecs.rs"]
mod e2e_v190_redteam_fix_robotics_codecs;
#[path = "legacy_user_erasure.rs"]
mod legacy_user_erasure;
#[path = "linked_span_rls.rs"]
mod linked_span_rls;
#[path = "span_view_erasure.rs"]
mod span_view_erasure;
#[path = "sql_insert_rls_and_waterfall_ui.rs"]
mod sql_insert_rls_and_waterfall_ui;
#[path = "superuser_lww_scope.rs"]
mod superuser_lww_scope;
#[cfg(feature = "full")]
#[path = "tape_erasure.rs"]
mod tape_erasure;
#[path = "tra104_encryption_status.rs"]
mod tra104_encryption_status;
#[path = "tra226_null_policy.rs"]
mod tra226_null_policy;
#[path = "tra314_media_track_header_auth.rs"]
mod tra314_media_track_header_auth;
#[cfg(feature = "full")]
#[path = "tra414_415_tde_upgrade.rs"]
mod tra414_415_tde_upgrade;
#[path = "tra61_compliance.rs"]
mod tra61_compliance;
#[path = "trajectory_rls_visible_spans.rs"]
mod trajectory_rls_visible_spans;
