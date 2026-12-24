//! Abstract Syntax Tree for SQL + ATQL (Agent Trajectory Query Language).

use crate::query::compaction::RehydrateMode;
use crate::storage::branching::MergeConflictPolicy;
use crate::storage::custom_tables::ColumnEncryption;
use crate::storage::iceberg_catalog::IcebergReadTarget;
use crate::storage::relations::ColumnDef;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOpKind {
    Union,
    UnionAll,
    Intersect,
    Except,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    Full,
    Cross,
    LeftSemi,
    LeftAnti,
    RightSemi,
    RightAnti,
    Asof,
    AsofLeft,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CteDef {
    pub name: String,
    pub query: SelectStmt,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JoinClause {
    pub kind: JoinKind,
    /// ClickHouse `ANY` join strictness: emit at most one match per outer row (first match).
    pub any_strictness: bool,
    pub table: TableRef,
    pub table_raw_name: Option<String>,
    pub final_modifier: bool,
    pub alias: Option<String>,
    /// Optional ANSI derived-table / table-alias column list (e.g. `AS sub (c1, c2)`).
    pub column_aliases: Vec<String>,
    /// Optional Apache Iceberg v2 time-travel selector on the joined table (`AS OF SNAPSHOT|VERSION|TIMESTAMP`).
    pub time_travel: Option<IcebergReadTarget>,
    pub on: Option<Expr>,
    /// Optional SQL `USING (col1, col2, ...)` join column list (mutually exclusive with `on`).
    pub using_cols: Vec<String>,
}

/// ClickHouse `[LEFT] ARRAY JOIN <expr> [AS <alias>]` row-expansion clause.
#[derive(Debug, Clone, PartialEq)]
pub struct ArrayJoinClause {
    pub expr: Expr,
    pub alias: Option<String>,
    pub left: bool,
}

/// Column definition for ClickHouse `CREATE TABLE` / `CREATE DICTIONARY` DDL.
#[derive(Debug, Clone, PartialEq)]
pub struct ClickHouseColSpec {
    pub name: String,
    pub ch_type: String,
    pub default_expr: Option<Expr>,
    pub materialized_expr: Option<Expr>,
    pub alias_expr: Option<Expr>,
    pub codec: Option<String>,
    pub comment: Option<String>,
    pub ttl: Option<String>,
    pub encryption: Option<ColumnEncryption>,
}

/// Secondary skipping index definition (`INDEX <name> <expr> TYPE <type> GRANULARITY <n>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickHouseIndexSpec {
    pub name: String,
    pub expr: String,
    pub index_type: String,
    pub granularity: u32,
}

/// Table projection definition (`PROJECTION <name> (SELECT ...)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickHouseProjectionSpec {
    pub name: String,
    pub query: String,
}

/// ClickHouse `ENGINE = ...` specification parsed from `CREATE TABLE` DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClickHouseTableEngineSpec {
    MergeTree,
    ReplacingMergeTree {
        version_col: Option<String>,
        is_deleted_col: Option<String>,
    },
    AggregatingMergeTree,
    SummingMergeTree {
        cols: Vec<String>,
    },
    CollapsingMergeTree {
        sign_col: String,
    },
    VersionedCollapsingMergeTree {
        sign_col: String,
        version_col: String,
    },
}

/// Target object kind for `SHOW CREATE [TABLE | VIEW | DICTIONARY] <name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowCreateKind {
    Table,
    View,
    Dictionary,
}

/// Administrative `SYSTEM ...` subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemCommand {
    FlushLogs,
    StopMerges { table: Option<String> },
    StartMerges { table: Option<String> },
    ReloadDictionaries,
    Compact { table: Option<String> },
    DropMarkCache,
    SyncReplica { table: Option<String> },
}

/// ClickHouse `SOURCE(...)` specification parsed from `CREATE DICTIONARY` DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClickHouseDictSourceSpec {
    Inline,
    Table(String),
    JsonFile(String),
}

/// Column positioning specifier for `ALTER TABLE ... ADD COLUMN ... [FIRST | AFTER <col>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterColumnPosition {
    End,
    First,
    After(String),
}

/// Individual action inside an `ALTER TABLE <name> <action> [, <action> ...]` statement.
#[derive(Debug, Clone, PartialEq)]
pub enum AlterTableAction {
    AddColumn {
        if_not_exists: bool,
        column: ClickHouseColSpec,
        primary_key: bool,
        not_null: bool,
        position: AlterColumnPosition,
    },
    DropColumn {
        if_exists: bool,
        name: String,
    },
    ModifyColumn {
        if_exists: bool,
        name: String,
        ch_type: String,
        default_expr: Option<Expr>,
        materialized_expr: Option<Expr>,
        alias_expr: Option<Expr>,
        codec: Option<String>,
        comment: Option<String>,
        ttl: Option<String>,
    },
    RenameColumn {
        if_exists: bool,
        old_name: String,
        new_name: String,
    },
    ClearColumn {
        if_exists: bool,
        name: String,
    },
    AddIndex {
        if_not_exists: bool,
        index: ClickHouseIndexSpec,
    },
    DropIndex {
        if_exists: bool,
        name: String,
    },
    MaterializeIndex {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    ClearIndex {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    AddProjection {
        if_not_exists: bool,
        projection: ClickHouseProjectionSpec,
    },
    DropProjection {
        if_exists: bool,
        name: String,
    },
    MaterializeProjection {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    ClearProjection {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    ModifyTtl {
        ttl: String,
    },
    RemoveTtl,
    ModifySetting {
        settings: Vec<(String, String)>,
    },
    ModifyComment {
        comment: String,
    },
    Update {
        assignments: Vec<(String, Expr)>,
        where_clause: Expr,
    },
    DeleteWhere {
        where_clause: Expr,
    },
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Statement {
    Select(SelectStmt),
    SetOp {
        left: Box<Statement>,
        op: SetOpKind,
        right: Box<Statement>,
        order_by: Vec<OrderByItem>,
        limit: Option<usize>,
        offset: usize,
    },
    BeginTx {
        read_only: bool,
    },
    CommitTx {
        and_chain: bool,
    },
    RollbackTx {
        and_chain: bool,
    },
    Savepoint {
        name: String,
    },
    ReleaseSavepoint {
        name: String,
    },
    RollbackToSavepoint {
        name: String,
    },
    CreateTable {
        name: String,
        columns: Vec<ColumnDef>,
    },
    CreateCustomTable {
        database: Option<String>,
        name: String,
        if_not_exists: bool,
        columns: Vec<ClickHouseColSpec>,
        engine: ClickHouseTableEngineSpec,
        partition_by: Option<String>,
        primary_key: Vec<String>,
        order_by: Vec<String>,
        ttl: Option<String>,
        settings: Vec<(String, String)>,
        comment: Option<String>,
        indexes: Vec<ClickHouseIndexSpec>,
        projections: Vec<ClickHouseProjectionSpec>,
        allow_extra_columns: Option<bool>,
    },
    AlterTable {
        database: Option<String>,
        table: String,
        actions: Vec<AlterTableAction>,
    },
    RenameTable {
        old_database: Option<String>,
        old_name: String,
        new_database: Option<String>,
        new_name: String,
    },
    TruncateTable {
        database: Option<String>,
        name: String,
        if_exists: bool,
    },
    DropTable {
        database: Option<String>,
        name: String,
        if_exists: bool,
    },
    InsertInto {
        database: Option<String>,
        table: String,
        columns: Vec<String>,
        values: Vec<Vec<Expr>>,
        branch: Option<String>,
    },
    UpdateTable {
        database: Option<String>,
        table: String,
        assignments: Vec<(String, Expr)>,
        where_clause: Option<Expr>,
    },
    DeleteFrom {
        database: Option<String>,
        table: String,
        where_clause: Option<Expr>,
    },
    CreateIndex {
        index_name: String,
        table_name: String,
        column_name: String,
        index_kind: String,
    },
    DropIndex {
        index_name: String,
    },
    ShowIndexes,
    AnalyzeTable {
        database: Option<String>,
        table_name: String,
    },
    CreateRole {
        role_name: String,
        is_superuser: bool,
        can_write: bool,
        api_key: Option<String>,
    },
    DropRole {
        role_name: String,
    },
    GrantRole {
        role_name: String,
        table: String,
        can_write: bool,
    },
    RevokeRole {
        role_name: String,
        table: String,
        revoke_read: bool,
        revoke_write: bool,
    },
    ShowRoles,
    SetRole {
        role_name: Option<String>,
    },
    CreatePolicy {
        policy_name: String,
        table_name: String,
        role_name: String,
        filter_column: String,
        filter_value: String,
    },
    DropPolicy {
        policy_name: String,
    },
    ShowPolicies,
    CreateEncryptionKey {
        name: String,
        cipher: Option<String>,
        secret: Option<String>,
    },
    RotateEncryptionKey {
        name: String,
        secret: Option<String>,
    },
    ShredEncryptionKey {
        name: String,
        if_exists: bool,
    },
    ShowEncryptionKeys,
    ShowEncryptionStatus,
    PrepareStmt {
        name: String,
        sql_template: String,
    },
    ExecutePrepared {
        name: String,
        params: Vec<String>,
    },
    DeallocatePrepared {
        name: String,
    },
    CopyTo {
        table: String,
        path: String,
        format: String,
    },
    CopyFrom {
        table: String,
        path: String,
        format: String,
    },
    Notify {
        channel: String,
        payload: String,
    },
    Listen {
        channel: String,
        limit: usize,
    },
    CreateTrigger {
        trigger_name: String,
        table_name: String,
        field_name: String,
        expected_value: String,
        notify_channel: String,
    },
    DropTrigger {
        trigger_name: String,
    },
    ShowTriggers,
    RestorePitr {
        source_dir: String,
        target_dir: String,
        target_lsn: u64,
        /// `BASE '<backup>'`: start from this retained backup instead of the WAL from LSN 1
        /// or the local `pitr_base/` copy.
        base_backup: Option<String>,
    },
    ShowTree {
        trace_id: String,
    },
    ShowLineage,
    ShowTimeline {
        trace_id: String,
    },
    ShowTables,
    ShowViews,
    ShowTiers,
    ShowQueries {
        limit: usize,
    },
    DescribeTable {
        database: Option<String>,
        table: String,
    },
    CreateView {
        name: String,
        or_replace: bool,
        if_not_exists: bool,
        columns: Vec<String>,
        query_sql: String,
    },
    CreateMaterializedView {
        name: String,
        query_sql: String,
    },
    CreateClickHouseMv {
        name: String,
        or_replace: bool,
        if_not_exists: bool,
        target_table: Option<String>,
        order_by: Vec<String>,
        populate: bool,
        select: Box<SelectStmt>,
    },
    RefreshMaterializedView {
        name: String,
    },
    DropMaterializedView {
        name: String,
        if_exists: bool,
    },
    CreateDictionary {
        name: String,
        or_replace: bool,
        if_not_exists: bool,
        columns: Vec<ClickHouseColSpec>,
        primary_keys: Vec<String>,
        source: ClickHouseDictSourceSpec,
        layout: String,
        lifetime_secs: u64,
    },
    DropDictionary {
        name: String,
        if_exists: bool,
    },
    ReloadDictionary {
        name: String,
    },
    ShowDictionaries,
    ArchiveToTape {
        tape_path: String,
        before_ns: Option<u64>,
        offload: bool,
    },
    RestoreFromTape {
        tape_path: String,
    },
    ApplyRetention,
    BackupTo {
        dir: String,
    },
    DeleteUser {
        user_id: String,
    },
    PurgeTrace {
        trace_id: String,
    },
    Vacuum,
    VacuumTable {
        database: Option<String>,
        table: String,
    },
    OptimizeTable {
        database: Option<String>,
        table: String,
        final_modifier: bool,
        deduplicate: bool,
        /// `OPTIMIZE TABLE ... FINAL CLEANUP`: also drop `ReplacingMergeTree` delete rows.
        cleanup: bool,
    },
    CheckTable {
        database: Option<String>,
        table: String,
    },
    ShowCreate {
        kind: ShowCreateKind,
        database: Option<String>,
        name: String,
    },
    CreateDatabase {
        name: String,
        if_not_exists: bool,
    },
    DropDatabase {
        name: String,
        if_exists: bool,
    },
    ShowDatabases,
    UseDatabase {
        name: String,
    },
    ShowProcesses,
    KillQuery {
        query_id: String,
        sync: bool,
    },
    SystemCmd(SystemCommand),
    AnalyzeCache {
        trace_id: String,
    },
    AnalyzeVoice {
        target_id: String,
    },
    SyncMultimodal {
        trace_id: String,
        start_ms: Option<u64>,
        end_ms: Option<u64>,
    },
    DiffExperiments {
        exp_a: String,
        exp_b: String,
        metric: String,
    },
    DiffTrajectories {
        trace_a: String,
        trace_b: String,
        lcs_mode: bool,
    },
    DiffTrajectoryFailureCluster {
        where_clause: Option<Expr>,
        limit: usize,
    },
    AnalyzeKvCache {
        where_clause: Option<Expr>,
        limit: Option<usize>,
    },
    DetectAgentLoops {
        where_clause: Option<Expr>,
        limit: usize,
    },
    ScanMerklePii {
        tenant: Option<String>,
        limit: Option<usize>,
    },
    ScanMerklePatterns {
        patterns: Vec<String>,
        case_insensitive: bool,
        tenant: Option<String>,
        limit: Option<usize>,
    },
    SearchMerkleBm25 {
        query: String,
        tenant: Option<String>,
        limit: usize,
    },
    DiscoverCausalForks {
        min_support: u64,
        min_lift: f64,
        min_chi2: f64,
        tenant: Option<String>,
        limit: usize,
    },
    SimulateKvRouting {
        replicas: usize,
        input_usd_per_1m: f64,
        cached_input_usd_per_1m: f64,
        strip_dynamic_root_prefix: bool,
        max_context_turns: Option<u32>,
        tenant: Option<String>,
    },
    AnalyzeCohortRetention {
        table: TableRef,
        table_raw_name: Option<String>,
        entity_expr: Expr,
        bucket_expr: Expr,
        where_clause: Option<Expr>,
    },
    AnalyzeDrift {
        table: TableRef,
        table_raw_name: Option<String>,
        val_expr: Expr,
        split_expr: Expr,
        baseline_value: String,
        current_value: String,
        bins: usize,
        where_clause: Option<Expr>,
    },
    DetectChangepoints {
        table: TableRef,
        table_raw_name: Option<String>,
        val_expr: Expr,
        order_by: Option<OrderByItem>,
        drift_k: f64,
        threshold_h: f64,
        mad_window: Option<usize>,
        mad_z: Option<f64>,
        where_clause: Option<Expr>,
        limit: Option<usize>,
    },
    AnalyzeCorrelation {
        table: TableRef,
        table_raw_name: Option<String>,
        columns: Vec<(String, Expr)>,
        where_clause: Option<Expr>,
    },
    CreateExternalTable {
        name: String,
        if_not_exists: bool,
        engine: String,
        location: String,
        /// `true` when parsed via v1.11 `FORMAT PARQUET|ICEBERG LOCATION '<uri>'` (KMS-encrypted
        /// `ExternalTableCatalog` + fail-closed `ExternalAccessPolicy`); `false` for legacy
        /// v1.4/v1.10 `ENGINE = Parquet(...)` / `ENGINE = ICEBERG LOCATION '...'`.
        is_format_syntax: bool,
        tenant: Option<String>,
    },
    DropExternalTable {
        name: String,
        if_exists: bool,
    },
    ShowExternalTables,
    PromoteDataset {
        dataset_name: String,
        where_clause: Option<Expr>,
    },
    Replay {
        trace_id: String,
        from_step: u32,
    },
    ClusterFailures {
        k: usize,
        experiment: Option<String>,
        entity: String,
        where_clause: Option<Expr>,
    },
    HybridSearch {
        query: String,
        limit: usize,
    },
    MineDpo {
        min_margin: f64,
    },
    MineGrpo {
        min_std: f64,
    },
    RecallMemory {
        query: String,
        user_id: Option<String>,
        as_of_ns: Option<u64>,
        limit: usize,
    },
    ExportLeRobot {
        episode_id: String,
    },
    // ── v1.9.0 Statements: Compaction Rehydration, Verifiable Proofs, CoW Branching,
    //    Streaming Continuous Alerts, and Robotics Hard-Scenario Mining ──
    RehydrateTrajectory {
        trace_id: String,
        mode: RehydrateMode,
        tenant: Option<String>,
    },
    AnalyzeCompaction {
        trace_id: String,
        tenant: Option<String>,
    },
    ProveTrace {
        trace_id: String,
        tenant: Option<String>,
    },
    ProveErasure {
        key_name: String,
    },
    VerifyProof {
        proof_json: String,
    },
    ShowAttestationPublicKey,
    SliceVideo {
        target: String,
        start_ns: u64,
        end_ns: u64,
        format: String,
        tenant: Option<String>,
    },
    UpdateTrainingPriority {
        sample_id: String,
        priority: f64,
        tenant: Option<String>,
    },
    ShowTrainingStreamStats {
        tenant: Option<String>,
    },
    CreateBranch {
        name: String,
        parent: Option<String>,
        description: String,
        tenant: Option<String>,
    },
    ShowBranches {
        tenant: Option<String>,
    },
    DiffBranch {
        base: String,
        target: String,
        tenant: Option<String>,
    },
    MergeBranch {
        source: String,
        target: String,
        policy: MergeConflictPolicy,
        tenant: Option<String>,
    },
    DropBranch {
        name: String,
        if_exists: bool,
        tenant: Option<String>,
    },
    CreateContinuousAlert {
        name: String,
        metric: String,
        condition_type: String,
        threshold: f64,
        severity: Option<String>,
        cooldown_ms: Option<u64>,
        webhook_url: Option<String>,
        tenant: Option<String>,
        if_not_exists: bool,
    },
    ShowContinuousAlerts {
        tenant: Option<String>,
    },
    DropContinuousAlert {
        name: String,
        if_exists: bool,
        tenant: Option<String>,
    },
    ShowAlertHistory {
        limit: usize,
        tenant: Option<String>,
    },
    MineScenarios {
        ttc_below: Option<f64>,
        disengagement: bool,
        hard_brake_g: Option<f64>,
        pre_ms: u64,
        post_ms: u64,
        limit: Option<usize>,
        tenant: Option<String>,
    },
    VerifyIntegrity,
    // ── v1.11.0 Statements: Compliance POST, Incremental Rollup MVs, Streaming/CDC Admin,
    //    and Cross-Region Geo-Residency ──
    VerifyCompliance,
    CreateRollupView {
        name: String,
        if_not_exists: bool,
        tenant: Option<String>,
        time_bucket_ns: u64,
        group_by_fields: Vec<String>,
        where_filters: Vec<crate::streaming::incremental_mv::RollupFilter>,
        metrics: Vec<crate::streaming::incremental_mv::RollupMetricSpec>,
        max_groups_per_view: Option<usize>,
    },
    ShowRollupViews {
        tenant: Option<String>,
    },
    DropRollupView {
        name: String,
        if_exists: bool,
        tenant: Option<String>,
    },
    ShowStreamSources {
        tenant: Option<String>,
    },
    ShowCdcSinks {
        tenant: Option<String>,
    },
    SetGeoResidencyPolicy {
        tenant_id: String,
        home_region: String,
        replica_regions: Vec<String>,
        strict_pinned: bool,
    },
    DropGeoResidencyPolicy {
        tenant_id: String,
        if_exists: bool,
    },
    ShowGeoResidencyPolicies,
    ShowReplicationStatus,
    Explain(Box<Statement>),
    ExplainAnalyze(Box<Statement>),
    ExplainEstimate(Box<Statement>),
    Stats,
    Flush,
    Compact,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SelectStmt {
    pub ctes: Vec<CteDef>,
    pub distinct: bool,
    pub projections: Vec<SelectItem>,
    pub from: TableRef,
    pub from_raw_name: Option<String>,
    pub final_modifier: bool,
    pub from_alias: Option<String>,
    /// Optional ANSI derived-table / table-alias column list (e.g. `AS c_orders (c_custkey, c_count)`).
    pub from_column_aliases: Vec<String>,
    /// Optional Apache Iceberg v2 time-travel selector (`AS OF SNAPSHOT`, `AS OF VERSION`, `AS OF TIMESTAMP`).
    pub time_travel: Option<IcebergReadTarget>,
    /// Optional TrajectDB CoW data branch selector (`FROM spans BRANCH '<name>'` / `AS OF BRANCH '<name>'`).
    pub branch: Option<String>,
    pub joins: Vec<JoinClause>,
    pub array_joins: Vec<ArrayJoinClause>,
    pub sample: Option<f64>,
    pub where_clause: Option<Expr>,
    pub group_by: Vec<String>,
    /// Full expression ASTs for `GROUP BY` (supports `DATE_TRUNC(...)`, `toStartOfHour(...)`,
    /// `TIME_BUCKET(...)`, `WIDTH_BUCKET(...)`, `attributes->'k'`, aliases, and ordinals `1, 2`).
    pub group_by_exprs: Vec<Expr>,
    pub with_rollup: bool,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderByItem>,
    pub limit_by: Option<(usize, Vec<Expr>)>,
    pub limit: Option<usize>,
    pub offset: usize,
    /// Trailing `UNION [ALL|DISTINCT] / INTERSECT / EXCEPT` branches inside subqueries/CTEs.
    pub set_ops: Vec<(SetOpKind, SelectStmt)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TableRef {
    Spans,
    Traces,
    Conversations,
    Users,
    Scores,
    Datasets,
    DatasetNamed { name: String, version: Option<u32> },
    Experiments,
    ExperimentNamed { id: String },
    Checkpoints,
    PromptCacheStats,
    Memories,
    Generations,
    RlSignals,
    SensorFrames,
    Plans,
    MediaAssets,
    ComputerActions,
    VoiceSessions,
    VoiceTurns,
    MediaTracks,
    StorageTiers,
    QueryLog,
    TableStats,
    AttributeCatalog,
    Subquery(Box<SelectStmt>),
    MaterializedView(String),
    ExternalParquet {
        uri: String,
    },
    ExternalIceberg {
        uri: String,
    },
    RollupView {
        name: String,
    },
    RolloutForest {
        prompt_group: Option<String>,
        project_id: Option<String>,
        gamma: Option<f64>,
        gae_lambda: Option<f64>,
        method: Option<String>,
        hydrate_top_k: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    Wildcard,
    Expr { expr: Expr, alias: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrderByItem {
    pub column: String,
    pub desc: bool,
    pub expr: Option<Expr>,
    /// Optional explicit `NULLS FIRST` (`Some(true)`) / `NULLS LAST` (`Some(false)`).
    /// `None` uses the engine's default null ordering.
    pub nulls_first: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameUnits {
    Rows,
    Range,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameBound {
    UnboundedPreceding,
    Preceding(u64),
    CurrentRow,
    Following(u64),
    UnboundedFollowing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowFrame {
    pub units: WindowFrameUnits,
    pub start: WindowFrameBound,
    pub end: WindowFrameBound,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
}

impl Literal {
    /// Keep integers exact (including values beyond f64's 53-bit mantissa and UInt64 values above `i64::MAX`).
    pub(crate) fn parse_numeric(text: &str) -> Option<Self> {
        let text = text.trim();
        if let Ok(i) = text.parse::<i64>() {
            return Some(Self::Int(i));
        }
        #[cfg(feature = "full")]
        let allow_uint = !crate::cluster::apply_level::legacy_uint64_literals_and_json_active();
        #[cfg(not(feature = "full"))]
        let allow_uint = true;
        if allow_uint && let Ok(u) = text.parse::<u64>() {
            return Some(Self::UInt(u));
        }
        let f = text.parse::<f64>().ok()?;
        f.is_finite().then_some(Self::Float(f))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Like,
    ILike,
    NotLike,
    NotILike,
    Regex,
    IRegex,
    NotRegex,
    NotIRegex,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
}

/// Join one run of ANDs or ORs without building a left-deep tree. Pair
/// adjacent operands on each pass, retaining their order for short-circuit
/// evaluation. The parser and predicate rewrites must agree on this shape.
pub(crate) fn combine_predicates(op: BinOp, terms: Vec<Expr>) -> Option<Expr> {
    debug_assert!(matches!(op, BinOp::And | BinOp::Or));
    let mut level = std::collections::VecDeque::from(terms);
    while level.len() > 1 {
        let width = level.len();
        for _ in 0..width / 2 {
            let left = Box::new(level.pop_front()?);
            let right = Box::new(level.pop_front()?);
            level.push_back(Expr::Binary { left, op, right });
        }
        // The unpaired final operand belongs after the newly built pairs.
        if width % 2 != 0 {
            level.rotate_left(1);
        }
    }
    level.pop_front()
}

/// The column name a map subscript was written with when the parser read it as a lookup on
/// the span `attributes` map: `attrs_string` in `attrs_string['k']` or `t.attrs_string['k']`,
/// and `attributes` in `attributes['k']`. It is `None` for the other `attributes` lookup forms
/// (`attributes->'k'` and typed paths). The second field tells a subscript from
/// `mapContains(attrs_string, 'k')`, which the parser reads as `attributes->'k' IS NOT NULL`
/// ([`SubscriptForm`]).
///
/// The executor uses it to read a custom table's own `Map` column of that name instead of the
/// span attributes, as ClickHouse reads `m[k]` from the source's column `m`. It records only
/// how the query was written, so it never takes part in expression equality: `attrs_string['k']`
/// and `attributes['k']` compare equal, as they did before it existed.
#[derive(Debug, Clone, Default)]
pub struct SubscriptSource(pub Option<String>, pub SubscriptForm);

/// How a lookup that records its written column name ([`SubscriptSource`]) was written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SubscriptForm {
    /// A subscript, `m['k']`.
    #[default]
    Subscript,
    /// `mapContains(m, 'k')`. The parser reads it as `m['k'] IS NOT NULL`, so this marks the
    /// `JsonExtract` inside that `IsNull`. On a custom `Map` column the two differ: a missing
    /// key gives the value type's default, so `m['k'] IS NOT NULL` is true there.
    MapContains,
}

impl PartialEq for SubscriptSource {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl SubscriptSource {
    /// `column` (the parser's `attributes` or `<qualifier>.attributes`) spelled with the column
    /// name the subscript was written with, keeping any qualifier. `None` when there is no
    /// written name.
    pub fn written_column(&self, column: &str) -> Option<String> {
        let written = self.0.as_deref()?;
        Some(match column.rsplit_once('.') {
            Some((qualifier, _)) => format!("{qualifier}.{written}"),
            None => written.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Literal(Literal),
    /// 1-based SELECT-list column position written directly as a positive integer literal
    /// in `ORDER BY`, `GROUP BY`, or `LIMIT BY` (distinct from a constant expression that
    /// folds or merges to an integer).
    Ordinal(usize),
    Column(String),
    JsonExtract {
        column: String,
        path: String,
        /// The column name a subscript was written with; see [`SubscriptSource`].
        source_column: SubscriptSource,
    },
    Function {
        name: String,
        args: Vec<Expr>,
    },
    Lambda {
        params: Vec<String>,
        body: Box<Expr>,
    },
    CountDistinct(Box<Expr>),
    UnaryNeg(Box<Expr>),
    Cast {
        expr: Box<Expr>,
        target_type: String,
    },
    Window {
        func: String,
        args: Vec<Expr>,
        partition_by: Vec<String>,
        partition_by_exprs: Vec<Expr>,
        order_by: Vec<OrderByItem>,
        frame: Option<Box<WindowFrame>>,
    },
    InSubquery {
        expr: Box<Expr>,
        subquery: Box<SelectStmt>,
    },
    NotInSubquery {
        expr: Box<Expr>,
        subquery: Box<SelectStmt>,
    },
    Exists(Box<SelectStmt>),
    ScalarSubquery(Box<SelectStmt>),
    Binary {
        left: Box<Expr>,
        op: BinOp,
        right: Box<Expr>,
    },
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
        negated: bool,
    },
    Case {
        operand: Option<Box<Expr>>,
        branches: Vec<(Expr, Expr)>,
        else_expr: Option<Box<Expr>>,
    },
    Not(Box<Expr>),
    InList {
        expr: Box<Expr>,
        list: Vec<Literal>,
    },
    NotInList {
        expr: Box<Expr>,
        list: Vec<Literal>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    Matches(String),
    SimilarTo {
        text: String,
        top_k: usize,
    },
    Trajectory(String),
    QualifiedTrajectory(Box<(String, String)>),
}

/// Vector similarity / distance function recognized by the SQL hybrid & vector top-K planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorDistanceOp {
    Cosine,
    L2,
    Dot,
}

impl VectorDistanceOp {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cosine => "COSINE_DISTANCE",
            Self::L2 => "L2_DISTANCE",
            Self::Dot => "DOT_PRODUCT",
        }
    }
}

/// Top-K ranking mode extracted from a SQL `SELECT ... ORDER BY ... [LIMIT K]` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HybridQueryKind {
    /// `RRF(BM25_SCORE(...), COSINE_DISTANCE|L2_DISTANCE|DOT_PRODUCT(...)[, k])`
    HybridRrf,
    /// `BM25_SCORE(...) DESC`
    Bm25Only,
    /// `COSINE_DISTANCE|L2_DISTANCE(...) ASC` or `DOT_PRODUCT(...) DESC`
    VectorOnly,
}

impl HybridQueryKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HybridRrf => "HybridRrf",
            Self::Bm25Only => "Bm25Only",
            Self::VectorOnly => "VectorOnly",
        }
    }
}

/// Structured hybrid / vector / BM25 top-K ranking specification extracted from `ORDER BY`
/// (including `SELECT` projection alias resolution).
#[derive(Debug, Clone, PartialEq)]
pub struct HybridOrderSpec {
    pub kind: HybridQueryKind,
    /// Lexical search query literal from `BM25_SCORE(...)`.
    pub bm25_query: Option<String>,
    /// Optional target column from 2-arg `BM25_SCORE(col, 'query')`.
    pub bm25_column: Option<String>,
    /// Vector column referenced by `COSINE_DISTANCE` / `L2_DISTANCE` / `DOT_PRODUCT`.
    pub vector_column: Option<String>,
    /// Query vector literal parsed from `[...]`, `ARRAY[...]`, or `'[...]'`.
    pub query_vector: Option<Vec<f32>>,
    /// Vector distance operator (present for `HybridRrf` and `VectorOnly`).
    pub vector_metric: Option<VectorDistanceOp>,
    /// Reciprocal Rank Fusion smoothing constant `k` (default `60.0`).
    pub rrf_k: f64,
    /// BM25 weight inside `RRF(...)` (default `1.0`).
    pub bm25_weight: f64,
    /// Vector weight inside `RRF(...)` (default `1.0`).
    pub vec_weight: f64,
    /// Whether the primary `ORDER BY` item is `DESC`.
    pub descending: bool,
    /// Requested `LIMIT K` (if present).
    pub limit: Option<usize>,
    /// Resolved `SELECT` projection alias when `ORDER BY` referenced an alias.
    pub resolved_alias: Option<String>,
}
