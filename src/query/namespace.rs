//! Bind SQL names before planning. The physical catalog, grants and file paths use
//! bare names; a database qualifier may be removed only after matching the catalog.

use super::ast::*;
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};

pub(crate) fn split_name<'a>(name: &'a str, active: &'a str) -> (&'a str, &'a str) {
    name.split_once('.').unwrap_or((active, name))
}

/// In an unbound SELECT, only a bare source name can refer to a CTE.
/// Call before removing the database qualifier for catalog lookup.
pub(crate) fn references_cte(raw: Option<&str>, ctes: &std::collections::HashSet<String>) -> bool {
    !ctes.is_empty()
        && raw.is_some_and(|name| !name.contains('.') && ctes.contains(&name.to_ascii_lowercase()))
}

// A leading dot cannot occur in a parsed table identifier. Keep bound CTE keys
// disjoint from catalog keys, but expose the SQL spelling for implicit aliases.
const CTE_PREFIX: char = '.';

pub(crate) fn cte_key(name: &str) -> String {
    let mut key = format!("{CTE_PREFIX}{name}");
    key.make_ascii_lowercase();
    key
}

pub(super) fn implicit_alias(name: &str) -> &str {
    name.strip_prefix(CTE_PREFIX).unwrap_or(name)
}

pub(crate) fn bind_statement(
    db: &TrajectDb,
    stmt: &mut Statement,
    active: &str,
    wire_catalog: bool,
) -> Result<()> {
    Binder { db, active, wire_catalog, allow_missing: false, ctes: Vec::new() }.statement(stmt)
}

/// Bind SQL names while allowing `NotFound` table lookups (for example, pre-checking a
/// view body in a migration after an earlier statement created or renamed tables).
pub(crate) fn bind_statement_allow_missing(
    db: &TrajectDb,
    stmt: &mut Statement,
    active: &str,
    wire_catalog: bool,
) -> Result<()> {
    Binder { db, active, wire_catalog, allow_missing: true, ctes: Vec::new() }.statement(stmt)
}

struct Binder<'a> {
    db: &'a TrajectDb,
    active: &'a str,
    wire_catalog: bool,
    allow_missing: bool,
    ctes: Vec<String>,
}

impl Binder<'_> {
    fn check(&self, name: &str, database: Option<&str>) -> Result<()> {
        match self.db.custom_tables().check_table_database(name, database.unwrap_or(self.active)) {
            Ok(()) => Ok(()),
            Err(DbError::NotFound(_)) if self.allow_missing => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn table(&self, name: &mut String) -> Result<()> {
        let (database, table) = split_name(name, self.active);
        match self.db.custom_tables().check_table_database(table, database) {
            Ok(()) => {}
            Err(DbError::NotFound(_)) if self.allow_missing => {}
            Err(e) => return Err(e),
        }
        let prefix = name.len() - table.len();
        if prefix != 0 {
            name.replace_range(..prefix, "");
        }
        Ok(())
    }

    // Catalogs without a database field cannot represent non-default objects.
    fn default_object(&self, name: &mut String, creating: bool) -> Result<()> {
        let (database, object) = split_name(name, self.active);
        if !database.eq_ignore_ascii_case("default") {
            if creating {
                return Err(DbError::InvalidArgument(format!(
                    "cannot create '{database}.{object}': this object type is supported only in 'default'; use 'default.{object}'"
                )));
            }
            return Err(DbError::NotFound(format!("object '{database}.{object}' not found")));
        }
        let prefix = name.len() - object.len();
        if prefix != 0 {
            name.replace_range(..prefix, "");
        }
        Ok(())
    }

    fn statement(&mut self, stmt: &mut Statement) -> Result<()> {
        match stmt {
            Statement::Select(sel) => self.select(sel)?,
            // Bind the entire plan before EXPLAIN access checks. The executor must
            // not rebind a stripped name against the session database.
            Statement::SetOp { left, right, order_by, .. } => {
                self.statement(left)?;
                self.statement(right)?;
                self.order(order_by)?;
            }
            Statement::Explain(inner)
            | Statement::ExplainAnalyze(inner)
            | Statement::ExplainEstimate(inner) => self.statement(inner)?,
            Statement::DescribeTable { database, table: name } => {
                if !database
                    .as_deref()
                    .unwrap_or(self.active)
                    .eq_ignore_ascii_case("system")
                {
                    self.check(name, database.as_deref())?;
                }
            }
            Statement::DropTable { database, name, .. }
            | Statement::TruncateTable { database, name, .. }
            | Statement::VacuumTable { database, table: name }
            | Statement::OptimizeTable { database, table: name, .. }
            | Statement::CheckTable { database, table: name }
            | Statement::ShowCreate { database, kind: ShowCreateKind::Table, name }
            | Statement::AnalyzeTable { database, table_name: name } => {
                self.check(name, database.as_deref())?;
            }
            Statement::RenameTable { old_database, old_name, new_database, .. } => {
                let source = old_database.as_deref().unwrap_or(self.active);
                self.db.custom_tables().check_table_database(old_name, source)?;
                if !source.eq_ignore_ascii_case(new_database.as_deref().unwrap_or(self.active)) {
                    return Err(DbError::InvalidArgument("RENAME TABLE across databases is not supported".into()));
                }
            }
            Statement::GrantRole { table, .. } | Statement::RevokeRole { table, .. }
                if table.as_str() != "*" => self.table(table)?,
            Statement::ShowCreate { database, name, .. } => {
                let database = database.as_deref().unwrap_or(self.active);
                if !database.eq_ignore_ascii_case("default") {
                    return Err(DbError::NotFound(format!("object '{database}.{name}' not found")));
                }
            }
            Statement::CreateIndex { table_name: table, .. }
            | Statement::CreateTrigger { table_name: table, .. }
            | Statement::CreatePolicy { table_name: table, .. }
            | Statement::SystemCmd(SystemCommand::Compact { table: Some(table) }
                | SystemCommand::StartMerges { table: Some(table) }
                | SystemCommand::StopMerges { table: Some(table) }
                | SystemCommand::SyncReplica { table: Some(table) }) => self.table(table)?,
            Statement::InsertInto { database, table, values, .. } => {
                let is_builtin_insert = matches!(
                    table.trim().trim_matches('"').trim_matches('`').to_ascii_lowercase().as_str(),
                    "spans"
                        | "observations"
                        | "tracer_observation_span"
                        | "tracer_observation_span_v2"
                        | "scores"
                        | "annotations"
                        | "tracer_eval_logger"
                );
                let eff_db = match database.as_deref() {
                    Some(db)
                        if db.eq_ignore_ascii_case("public")
                            && is_builtin_insert
                            && !crate::cluster::apply_level::replicated_apply_below(2) =>
                    {
                        Some("default")
                    }
                    other => other,
                };
                self.check(table, eff_db)?;
                for row in values {
                    for value in row { self.expr(value)?; }
                }
            }
            Statement::UpdateTable { database, table, assignments, where_clause } => {
                self.check(table, database.as_deref())?;
                for (_, value) in assignments { self.expr(value)?; }
                self.filter(where_clause)?;
            }
            Statement::DeleteFrom { database, table, where_clause } => {
                self.check(table, database.as_deref())?;
                self.filter(where_clause)?;
            }
            Statement::AlterTable { database, table, actions } => {
                self.check(table, database.as_deref())?;
                for action in actions {
                    match action {
                        AlterTableAction::AddColumn { column, .. } => self.column(column)?,
                        AlterTableAction::ModifyColumn {
                            default_expr, materialized_expr, alias_expr, ..
                        } => {
                            self.filter(default_expr)?;
                            self.filter(materialized_expr)?;
                            self.filter(alias_expr)?;
                        }
                        AlterTableAction::Update { assignments, where_clause } => {
                            for (_, value) in assignments { self.expr(value)?; }
                            self.expr(where_clause)?;
                        }
                        AlterTableAction::DeleteWhere { where_clause } => self.expr(where_clause)?,
                        _ => {}
                    }
                }
            }
            Statement::CreateClickHouseMv { name, target_table, select, .. } => {
                self.default_object(name, true)?;
                if let Some(target) = target_table { self.table(target)?; }
                // Bind incremental view bodies in the same namespace as stored SQL views.
                Binder {
                    db: self.db,
                    active: "default",
                    wire_catalog: false,
                    allow_missing: self.allow_missing,
                    ctes: Vec::new(),
                }
                .select(select)?;
            }
            Statement::CreateCustomTable { columns, .. } => {
                for column in columns { self.column(column)?; }
            }
            Statement::CreateDictionary { name, source, columns, .. } => {
                self.default_object(name, true)?;
                if let ClickHouseDictSourceSpec::Table(table) = source { self.table(table)?; }
                for column in columns { self.column(column)?; }
            }
            Statement::CreateExternalTable { name, .. }
            | Statement::CreateView { name, .. }
            | Statement::CreateMaterializedView { name, .. }
            | Statement::CreateRollupView { name, .. } => self.default_object(name, true)?,
            Statement::DropExternalTable { name, .. }
            | Statement::RefreshMaterializedView { name }
            | Statement::DropMaterializedView { name, .. }
            | Statement::DropRollupView { name, .. }
            | Statement::DropDictionary { name, .. }
            | Statement::ReloadDictionary { name }
            | Statement::CopyFrom { table: name, .. } => self.default_object(name, false)?,
            Statement::PromoteDataset { where_clause, .. }
            | Statement::ClusterFailures { where_clause, .. }
            | Statement::DiffTrajectoryFailureCluster { where_clause, .. }
            | Statement::AnalyzeKvCache { where_clause, .. }
            | Statement::DetectAgentLoops { where_clause, .. } => self.filter(where_clause)?,
            Statement::AnalyzeCohortRetention {
                table, table_raw_name, entity_expr, bucket_expr, where_clause,
            }
            | Statement::AnalyzeDrift {
                table, table_raw_name, val_expr: entity_expr, split_expr: bucket_expr, where_clause, ..
            } => {
                self.source(table, table_raw_name)?;
                self.expr(entity_expr)?;
                self.expr(bucket_expr)?;
                self.filter(where_clause)?;
            }
            Statement::DetectChangepoints {
                table, table_raw_name, val_expr, order_by, where_clause, ..
            } => {
                self.source(table, table_raw_name)?;
                self.expr(val_expr)?;
                if let Some(item) = order_by { self.filter(&mut item.expr)?; }
                self.filter(where_clause)?;
            }
            Statement::AnalyzeCorrelation { table, table_raw_name, columns, where_clause } => {
                self.source(table, table_raw_name)?;
                for (_, expr) in columns { self.expr(expr)?; }
                self.filter(where_clause)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn column(&mut self, column: &mut ClickHouseColSpec) -> Result<()> {
        self.filter(&mut column.default_expr)?;
        self.filter(&mut column.materialized_expr)?;
        self.filter(&mut column.alias_expr)
    }

    fn source(&mut self, table: &mut TableRef, raw: &mut Option<String>) -> Result<()> {
        if let TableRef::Subquery(sub) = table {
            return self.select(sub);
        }
        if let Some(name) = raw {
            let low = name.to_ascii_lowercase();
            if low.starts_with("system.") {
                return Ok(());
            }
            if !crate::cluster::apply_level::legacy_pg_array_cast_and_quantified_active()
                && let Some((db_pfx, bare_tbl)) = name.split_once('.')
                && (db_pfx.eq_ignore_ascii_case("pg_catalog")
                    || db_pfx.eq_ignore_ascii_case("information_schema"))
            {
                let bare_low = bare_tbl.to_ascii_lowercase();
                let is_known_virtual = if db_pfx.eq_ignore_ascii_case("pg_catalog") {
                    crate::server::pgwire::is_known_virtual_pg_catalog_table(&bare_low)
                } else {
                    crate::server::pgwire::is_known_virtual_information_schema_table(&bare_low)
                };
                // Prefer any physical user table in a database named `pg_catalog` or
                // `information_schema`; only route to a known virtual catalog view if none exists.
                let has_physical = matches!(
                    self.db
                        .custom_tables()
                        .resolve_sql_source(bare_tbl, Some(db_pfx)),
                    Ok(true)
                );
                if is_known_virtual && !has_physical {
                    let canonical = format!("{}.{bare_low}", db_pfx.to_ascii_lowercase());
                    *name = canonical.clone();
                    *table = TableRef::MaterializedView(canonical);
                    return Ok(());
                }
            }
            if !self.ctes.is_empty() && !name.contains('.')
                && self.ctes.iter().any(|c| c.eq_ignore_ascii_case(name))
            {
                name.insert(0, CTE_PREFIX);
                *table = TableRef::MaterializedView(name.clone());
                return Ok(());
            }
            // A non-default physical `traces` must never route to the default virtual
            // rollup based on its projected columns. The same applies to other aliases.
            let (database, bare) = match name.rsplit_once('.') {
                // Only FROM/JOIN on these two protocols use the advertised, flat
                // `public` schema. DDL and write targets always require the real DB.
                Some((schema, bare)) if self.wire_catalog
                    && (schema.eq_ignore_ascii_case("public")
                        || schema.eq_ignore_ascii_case("trajectdb.public")) => (None, bare),
                Some((db, bare)) => (Some(db), bare),
                None => (Some(self.active), name.as_str()),
            };
            let physical = match self.db.custom_tables().resolve_sql_source(bare, database) {
                Ok(p) => p,
                Err(DbError::NotFound(_)) if self.allow_missing => {
                    database.is_some_and(|d| !d.eq_ignore_ascii_case("default"))
                }
                Err(e) => return Err(e),
            };
            let prefix = name.len() - bare.len();
            if prefix != 0 {
                name.replace_range(..prefix, "");
            }
            if physical && !matches!(table, TableRef::MaterializedView(_)) {
                *table = TableRef::MaterializedView(name.clone());
            }
        }
        Ok(())
    }

    fn select(&mut self, sel: &mut SelectStmt) -> Result<()> {
        let scope = self.ctes.len();
        for cte in &mut sel.ctes {
            self.select(&mut cte.query)?;
            self.ctes.push(cte.name.clone());
            cte.name.insert(0, CTE_PREFIX);
        }
        self.source(&mut sel.from, &mut sel.from_raw_name)?;
        for join in &mut sel.joins {
            self.source(&mut join.table, &mut join.table_raw_name)?;
            self.filter(&mut join.on)?;
        }
        for join in &mut sel.array_joins { self.expr(&mut join.expr)?; }
        for item in &mut sel.projections {
            if let SelectItem::Expr { expr, .. } = item { self.expr(expr)?; }
        }
        self.filter(&mut sel.where_clause)?;
        for expr in &mut sel.group_by_exprs { self.expr(expr)?; }
        self.filter(&mut sel.having)?;
        self.order(&mut sel.order_by)?;
        if let Some((_, exprs)) = &mut sel.limit_by {
            for expr in exprs { self.expr(expr)?; }
        }
        for (_, branch) in &mut sel.set_ops { self.select(branch)?; }
        self.ctes.truncate(scope);
        Ok(())
    }

    fn filter(&mut self, expr: &mut Option<Expr>) -> Result<()> {
        if let Some(e) = expr { self.expr(e)?; }
        Ok(())
    }

    fn order(&mut self, order: &mut [OrderByItem]) -> Result<()> {
        for item in order { self.filter(&mut item.expr)?; }
        Ok(())
    }

    // Bind nested sources before decorrelation, CTE expansion or vectorized joins
    // can move them out of their original scope. No work in the row evaluator.
    fn expr(&mut self, expr: &mut Expr) -> Result<()> {
        match expr {
            Expr::Exists(sub) | Expr::ScalarSubquery(sub) => self.select(sub)?,
            Expr::InSubquery { expr, subquery } | Expr::NotInSubquery { expr, subquery } => {
                self.expr(expr)?;
                self.select(subquery)?;
            }
            Expr::Function { args, .. } => {
                for arg in args { self.expr(arg)?; }
            }
            Expr::Window { args, partition_by_exprs, order_by, .. } => {
                for arg in args.iter_mut().chain(partition_by_exprs) { self.expr(arg)?; }
                self.order(order_by)?;
            }
            Expr::Binary { left, right, .. } => {
                self.expr(left)?;
                self.expr(right)?;
            }
            Expr::Lambda { body: e, .. } | Expr::Not(e) | Expr::UnaryNeg(e)
            | Expr::CountDistinct(e) | Expr::Cast { expr: e, .. } | Expr::IsNull { expr: e, .. }
            | Expr::InList { expr: e, .. } | Expr::NotInList { expr: e, .. } => self.expr(e)?,
            Expr::Between { expr, low, high, .. } => {
                self.expr(expr)?;
                self.expr(low)?;
                self.expr(high)?;
            }
            Expr::Case { operand, branches, else_expr } => {
                if let Some(e) = operand { self.expr(e)?; }
                for (cond, value) in branches {
                    self.expr(cond)?;
                    self.expr(value)?;
                }
                if let Some(e) = else_expr { self.expr(e)?; }
            }
            _ => {}
        }
        Ok(())
    }
}
