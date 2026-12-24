//! Opt-in span redistribution onto one operator-provisioned spare shard (`--auto-split-target`,
//! `TRA-27`).
//!
//! Only a standalone coordinator with one writer per shard and no reader routing may enable it.
//! The [`ShardSplitController`] keeps its own routing epoch, but coordinator traffic reaches the
//! shards through several independent paths (HTTP routes, SQL mutations, ClickHouse TCP and
//! PGwire). This mode fences all of them behind one gate for the whole split, from backfill
//! through cutover and source pruning, and answers `503` with a retry hint meanwhile.
use super::*;
use crate::cluster::rebalancer::{HttpShardSplitTransport, MigrationReport, ShardSplitConfig};
use std::sync::RwLockReadGuard;

type Controller = ShardSplitController<HttpShardSplitTransport>;

/// `TRBL01` journal file name inside the coordinator `--state-dir`.
const JOURNAL: &str = "shard-split.trbl";

pub(super) struct AutomaticSplit {
    controller: Arc<Controller>,
    target: String,
    target_id: u32,
    /// Single-flight latch shared by the background worker and the manual endpoint.
    migration: Mutex<()>,
    /// Every admitted coordinator operation holds a read guard; a split holds the write guard.
    traffic: RwLock<()>,
    /// Set before the write guard is requested, so new operations fail fast instead of queueing.
    pub(super) paused: AtomicBool,
}

impl CoordinatorConfig {
    /// Open the `shard-split.trbl` journal of the opt-in automatic span split, finish any
    /// interrupted split and return the configuration together with the ring to serve.
    ///
    /// Call this before [`spawn_coordinator_with_config`] so recovery completes before any
    /// listener binds. Without `target` the seed ring is returned unchanged, but a journal left
    /// in the state directory is refused: only the same spare may recover it, and this mode and
    /// the manual `active_migration.json` state must never compete to choose the startup ring.
    pub fn configure_automatic_split(
        self,
        seed: ConsistentHashRing,
        target: Option<&str>,
        max_spans: Option<u64>,
        rate: Option<u64>,
    ) -> Result<(Self, ConsistentHashRing)> {
        if target.is_none() && (max_spans.is_some() || rate.is_some()) {
            return Err(DbError::InvalidArgument(
                "--auto-split-max-spans and --auto-split-rate require --auto-split-target".into(),
            ));
        }
        let explicit_dir = if self.state_dir_is_temp_fallback {
            None
        } else {
            self.state_dir.clone()
        };
        let Some(dir) = explicit_dir else {
            if target.is_some() {
                return Err(DbError::InvalidArgument(
                    "automatic split requires an explicit --state-dir".into(),
                ));
            }
            return Ok((self, seed));
        };
        let journal = dir.join(JOURNAL);
        let Some(target) = target else {
            if journal.try_exists()? {
                return Err(DbError::InvalidArgument(format!(
                    "{} holds an automatic split journal; restart with the same --auto-split-target to recover it",
                    journal.display()
                )));
            }
            return Ok((self, seed));
        };
        if self.coordinator_replicas != 1
            || self.control_plane.is_some()
            || !self.raft_http_endpoints.is_empty()
            || self.multi_raft_router.is_some()
            || !self.reader_pool.is_empty()
            || !self.reader_endpoints.is_empty()
            || self.readers_headless_dns.is_some()
            || seed.all_shards().iter().any(|s| s.endpoints.len() != 1)
        {
            return Err(DbError::InvalidArgument(
                "automatic split requires one standalone coordinator and one writer per shard, without Raft or reader routing".into(),
            ));
        }
        if load_active_migration_from_dir(&dir)?.is_some()
            || !load_retained_exclusions_from_dir(&dir)?.is_empty()
        {
            return Err(DbError::InvalidArgument(
                "the state directory holds manual rebalance state; use a dedicated --state-dir for automatic split".into(),
            ));
        }
        let require_tls = self.client_tls.is_some() || self.server_tls.is_some();
        let target = normalize_valid_endpoint(target, require_tls).ok_or_else(|| {
            DbError::InvalidArgument("invalid --auto-split-target URL or TLS configuration".into())
        })?;
        if seed
            .all_shards()
            .iter()
            .any(|s| s.endpoints.contains(&target))
        {
            return Err(DbError::InvalidArgument(
                "--auto-split-target must be a separate empty shard".into(),
            ));
        }
        let target_id = seed
            .all_shards()
            .iter()
            .map(|s| s.shard_id)
            .max()
            .and_then(|id| id.checked_add(1))
            .ok_or_else(|| DbError::InvalidArgument("no available next shard ID".into()))?;
        let mut transport = HttpShardSplitTransport::new();
        if let Some(key) = &self.default_admin_api_key {
            transport = transport.with_api_key(key.clone());
        } else if !self.api_key_hashes.is_empty() || self.oidc_enabled {
            return Err(DbError::InvalidArgument(
                "automatic split needs an admin API key for authenticated shard RPCs".into(),
            ));
        }
        if let Some(tls) = self.mtls_client.as_ref().or(self.client_tls.as_ref()) {
            transport = transport.with_tls(tls.clone());
        }
        let mut split_config = ShardSplitConfig {
            max_spans_per_sec: rate.unwrap_or_default(),
            skew: self.skew_detector_config.clone(),
            ..Default::default()
        };
        if let Some(limit) = max_spans {
            split_config.skew.max_shard_spans = limit;
        }
        validate_or_init_coord_state_dir(&dir, false)?;
        let controller = Arc::new(ShardSplitController::open(
            seed.clone(),
            Arc::new(transport),
            split_config,
            journal,
            self.spill_key_ring.clone(),
        )?);
        let mut expanded = seed.clone();
        expanded.add_shard(target_id, vec![target.clone()]);
        let (seed_json, expanded_json) = (seed.to_json(), expanded.to_json());
        let active_json = controller.active_ring().to_json();
        if (active_json != seed_json && active_json != expanded_json)
            || controller.history().iter().any(|r| {
                r.source_ring.to_json() != seed_json || r.target_ring.to_json() != expanded_json
            })
        {
            return Err(DbError::InvalidArgument(
                "configured seed shards or spare differ from the persisted split journal".into(),
            ));
        }
        match controller.resume_in_flight() {
            Ok(Some(report)) => eprintln!(
                "[trajectdb-coord] resumed automatic split {} ({})",
                report.migration_id,
                report.phase.as_str()
            ),
            Ok(None) => {}
            // Serve nothing until the background worker finishes the recorded split.
            Err(e) => eprintln!(
                "[trajectdb-coord] automatic split recovery failed, traffic stays paused until a retry succeeds: {e}"
            ),
        }
        let ring = controller.active_ring();
        let paused = controller.in_flight_record().is_some();
        let mut config = self.with_rebalancer(controller.clone());
        config.automatic_split = Some(Arc::new(AutomaticSplit {
            controller,
            target,
            target_id,
            migration: Mutex::new(()),
            traffic: RwLock::new(()),
            paused: AtomicBool::new(paused),
        }));
        Ok((config, ring))
    }
}

impl CoordinatorState {
    /// Admit one client operation. With automatic split configured, the returned guard keeps a
    /// split from starting until the operation finishes; while a split runs this fails fast.
    pub(super) fn admit_operation(&self) -> Result<Option<RwLockReadGuard<'_, ()>>> {
        let Some(split) = self.automatic_split.as_ref() else {
            return Ok(None);
        };
        let busy = || DbError::ResourceExhausted("shard split in progress, retry shortly".into());
        if split.paused.load(Ordering::Acquire) {
            return Err(busy());
        }
        let guard = split.traffic.try_read().map_err(|_| busy())?;
        if split.paused.load(Ordering::Acquire) {
            return Err(busy());
        }
        Ok(Some(guard))
    }
}

impl AutomaticSplit {
    fn complete(&self) -> bool {
        self.controller
            .active_ring()
            .all_shards()
            .iter()
            .any(|s| s.shard_id == self.target_id)
            && self.controller.in_flight_record().is_none()
    }

    fn require_not_stateless_s3(&self, id: u32, endpoints: &[String]) -> Result<()> {
        let (status, body) = self.controller.transport().request_any_endpoint(
            endpoints,
            "GET",
            "/api/v1/admin/doctor",
            &[],
            true,
            true,
        )?;
        if status == 404 && String::from_utf8_lossy(&body).contains("route not found") {
            return Ok(());
        }
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "doctor probe from shard {id} returned HTTP {status}"
            )));
        }
        let data = json::parse(&String::from_utf8_lossy(&body))?;
        if data.get("stateless_s3").and_then(JsonValue::as_bool) == Some(true) {
            return Err(DbError::InvalidArgument(format!(
                "online shard rebalance is not yet supported for --stateless-s3 shards (shard {id} is running in stateless S3 mode)"
            )));
        }
        Ok(())
    }

    fn stats(&self, id: u32, endpoints: &[String]) -> Result<ShardLoadSample> {
        self.require_not_stateless_s3(id, endpoints)?;
        let (status, body) = self.controller.transport().request_any_endpoint(
            endpoints,
            "GET",
            "/api/v1/stats",
            &[],
            true,
            true,
        )?;
        if status != 200 {
            return Err(DbError::Http(format!(
                "stats from shard {id} returned HTTP {status}"
            )));
        }
        let data = json::parse(&String::from_utf8_lossy(&body))?;
        let field = |key: &str| -> Result<u64> {
            data.get(key)
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| DbError::Codec(format!("shard {id} stats missing {key}")))
        };
        if field("eval_scores_count")? != 0 || field("materialized_views_count")? != 0 {
            return Err(DbError::InvalidArgument(format!(
                "automatic split supports span-only shards; shard {id} holds scores or materialized views"
            )));
        }
        Ok(ShardLoadSample::new(
            id,
            field("total_spans")?,
            field("columnar_disk_bytes")?,
            0.0,
            0.0,
        ))
    }

    fn samples(&self) -> Result<Vec<ShardLoadSample>> {
        self.controller
            .active_ring()
            .all_shards()
            .iter()
            .map(|s| self.stats(s.shard_id, &s.endpoints))
            .collect()
    }

    fn require_empty_spare(&self) -> Result<()> {
        if self
            .stats(self.target_id, std::slice::from_ref(&self.target))?
            .span_count
            != 0
        {
            return Err(DbError::InvalidArgument(
                "automatic split spare must be empty".into(),
            ));
        }
        Ok(())
    }

    /// Body of [`Self::run`] while every coordinator operation is fenced.
    fn split_fenced(&self, manual: bool) -> Result<Option<MigrationReport>> {
        if self.controller.in_flight_record().is_some() {
            return self.controller.resume_in_flight();
        }
        let samples = self.samples()?;
        self.require_empty_spare()?;
        let endpoints = vec![self.target.clone()];
        if manual {
            self.controller
                .execute_split(self.target_id, endpoints, Some("operator request".into()))
                .map(Some)
        } else {
            self.controller.maybe_autonomous_split(&samples, endpoints)
        }
    }

    fn run(&self, state: &CoordinatorState, manual: bool) -> Result<Option<MigrationReport>> {
        let _one = self
            .migration
            .try_lock()
            .map_err(|_| DbError::Conflict("another shard split is already in progress".into()))?;
        if self.complete() {
            return Ok(None);
        }
        self.paused.store(true, Ordering::Release);
        let _gate = self
            .traffic
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let result = self.split_fenced(manual);
        // An unfinished split keeps traffic paused; the worker resumes it on the next tick.
        if self.controller.in_flight_record().is_none() {
            *state
                .ring
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))? = self.controller.active_ring();
            state.invalidate_query_cache();
            self.paused.store(false, Ordering::Release);
        }
        result
    }

    /// One background evaluation. The skew check and the spare check run before traffic is
    /// paused, so an unsuitable spare does not pause the cluster on every probe interval.
    fn tick(&self, state: &CoordinatorState) -> Result<Option<MigrationReport>> {
        if self.controller.in_flight_record().is_none() {
            if self
                .controller
                .evaluate_skew(&self.samples()?)
                .recommended_plan
                .is_none()
            {
                return Ok(None);
            }
            self.require_empty_spare()?;
        }
        self.run(state, false)
    }

    pub(super) fn manual(
        &self,
        state: &CoordinatorState,
        id: u32,
        endpoints: &[String],
        prune: bool,
    ) -> HttpResponse {
        if id != self.target_id || endpoints != std::slice::from_ref(&self.target) || !prune {
            return HttpResponse::error_json(
                409,
                "automatic split mode accepts only the configured spare shard with prune_source enabled",
            );
        }
        match self.run(state, true) {
            Ok(Some(report)) => {
                let status = if report.phase == RebalancePhase::Committed {
                    200
                } else {
                    409
                };
                HttpResponse::json(status, report.to_json().to_canonical_string())
            }
            Ok(None) => HttpResponse::error_json(409, "the configured spare is already in the active ring"),
            Err(e) => HttpResponse::error_json(e.http_status(), &e.to_string()),
        }
    }

    pub(super) fn status(&self) -> HttpResponse {
        match self.controller.history().pop() {
            Some(record) => HttpResponse::json(200, record.to_json().to_canonical_string()),
            None => HttpResponse::json(200, r#"{"phase":"IDLE","dual_write_active":false}"#.into()),
        }
    }

    pub(super) fn spawn(
        state: Arc<CoordinatorState>,
        shutdown: Arc<AtomicBool>,
        interval: Duration,
    ) -> Result<Option<thread::JoinHandle<()>>> {
        let Some(split) = state.automatic_split.clone() else {
            return Ok(None);
        };
        let handle = thread::Builder::new()
            .name("trajectdb-auto-split".into())
            .spawn(move || {
                while !shutdown.load(Ordering::Acquire)
                    && !state.draining.load(Ordering::Acquire)
                    && !split.complete()
                {
                    let outcome =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| split.tick(&state)));
                    match outcome {
                        Ok(Ok(Some(report))) => eprintln!(
                            "[trajectdb-coord] automatic split {} {}",
                            report.migration_id,
                            report.phase.as_str()
                        ),
                        Ok(Ok(None)) => {}
                        Ok(Err(e)) => eprintln!("[trajectdb-coord] automatic split: {e}"),
                        Err(_) => eprintln!("[trajectdb-coord] automatic split worker panicked"),
                    }
                    thread::park_timeout(interval);
                }
            })?;
        Ok(Some(handle))
    }
}
