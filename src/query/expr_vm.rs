//! Vectorized Register-Based Bytecode Expression VM operating on L1-resident
//! 1,024-row column batches.
//!
//! Features:
//! - Flat bytecode [`VmProgram`] compiled from SQL [`crate::query::ast::Expr`] trees with
//!   strict op/register/depth caps (`MAX_VM_OPS = 4096`, `MAX_VM_REGS = 256`) to prevent DoS.
//! - Bit-parallel 64-row-at-a-time SQL Three-Valued Logic (`And3vl`, `Or3vl`, `Not3vl`, `IsNull`,
//!   `IsNotNull`) using stacked `[u64; 16]` bitmaps (`1024 / 64 = 16` words per L1 batch).
//! - Strict IEEE-754 NaN comparison semantics, SQL-safe float/int division & modulo (div-by-0 and
//!   `i64::MIN / -1` produce `NULL` with zero panics), and seamless `None` fallback to the AST
//!   evaluator for unsupported constructs (UDFs, regexes, subqueries, string expressions).

use crate::query::ast::{BinOp, Expr, Literal};

/// L1-cache-resident vector batch size in rows (16 x 64-bit bitmap words).
pub const VM_BATCH_SIZE: usize = 1024;
const VM_BITMAP_WORDS: usize = VM_BATCH_SIZE / 64;

/// Maximum bytecode instructions allowed in a single compiled [`VmProgram`].
pub const MAX_VM_OPS: usize = 4096;
/// Maximum virtual registers allowed in a single compiled [`VmProgram`].
pub const MAX_VM_REGS: usize = 256;
/// Maximum AST recursion depth during compilation to guard against pathological nesting.
const MAX_COMPILE_DEPTH: usize = 128;

/// Value type carried by VM registers and [`VmProgram`] results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmType {
    F64,
    I64,
    Bool,
}

/// Typed columnar backing storage inside a [`VmColumnBatch`].
#[derive(Debug, Clone)]
pub enum VmColumnData {
    Float64(Vec<f64>),
    Int64(Vec<i64>),
    Bool(Vec<u8>),
    Utf8(Vec<String>),
}

/// Single named column with a packed validity bitmap (`1` = valid/non-null, `0` = NULL).
#[derive(Debug, Clone)]
pub struct VmColumn {
    pub name: String,
    pub data: VmColumnData,
    /// Packed validity bitmap (`bit i == 1` means non-null; `0` means NULL).
    pub validity: Vec<u64>,
}

/// Columnar batch passed into [`VmProgram`] evaluation kernels.
///
/// Designed for L1-resident batches of `row_count <= VM_BATCH_SIZE` (1,024 rows),
/// and transparently tiles larger batches in 1,024-row slices without panicking.
#[derive(Debug, Clone)]
pub struct VmColumnBatch {
    pub columns: Vec<VmColumn>,
    pub row_count: usize,
    /// Optional active selection bitmask (`1` = active row, `0` = excluded).
    pub selection: Option<Vec<u64>>,
}

impl VmColumnBatch {
    /// Create an empty column batch with `row_count` rows and no columns yet.
    pub fn new(row_count: usize) -> Self {
        Self {
            columns: Vec::new(),
            row_count,
            selection: None,
        }
    }

    /// Attach an active selection bitmask (`1` = active, `0` = inactive).
    pub fn with_selection(mut self, selection: Vec<u64>) -> Self {
        self.selection = Some(selection);
        self
    }

    /// Append a `Float64` column (`validity = None` marks all rows non-null).
    pub fn add_f64_col(
        &mut self,
        name: impl Into<String>,
        values: Vec<f64>,
        validity: Option<Vec<u64>>,
    ) {
        let valid = validity.unwrap_or_else(|| all_valid_bitmap(self.row_count));
        self.columns.push(VmColumn {
            name: name.into(),
            data: VmColumnData::Float64(values),
            validity: valid,
        });
    }

    /// Append an `Int64` column (`validity = None` marks all rows non-null).
    pub fn add_i64_col(
        &mut self,
        name: impl Into<String>,
        values: Vec<i64>,
        validity: Option<Vec<u64>>,
    ) {
        let valid = validity.unwrap_or_else(|| all_valid_bitmap(self.row_count));
        self.columns.push(VmColumn {
            name: name.into(),
            data: VmColumnData::Int64(values),
            validity: valid,
        });
    }

    /// Append a `Bool` (`0`/`1` byte) column (`validity = None` marks all rows non-null).
    pub fn add_bool_col(
        &mut self,
        name: impl Into<String>,
        values: Vec<u8>,
        validity: Option<Vec<u64>>,
    ) {
        let valid = validity.unwrap_or_else(|| all_valid_bitmap(self.row_count));
        self.columns.push(VmColumn {
            name: name.into(),
            data: VmColumnData::Bool(values),
            validity: valid,
        });
    }

    /// Append a `Utf8` column (`validity = None` marks all rows non-null).
    pub fn add_utf8_col(
        &mut self,
        name: impl Into<String>,
        values: Vec<String>,
        validity: Option<Vec<u64>>,
    ) {
        let valid = validity.unwrap_or_else(|| all_valid_bitmap(self.row_count));
        self.columns.push(VmColumn {
            name: name.into(),
            data: VmColumnData::Utf8(values),
            validity: valid,
        });
    }
}

/// Allocate a packed validity bitmap with bits `0..row_count` set to `1` and trailing bits `0`.
#[inline]
pub fn all_valid_bitmap(row_count: usize) -> Vec<u64> {
    let words = row_count.div_ceil(64);
    let mut out = vec![u64::MAX; words];
    let rem = row_count & 63;
    if rem != 0
        && let Some(last) = out.last_mut()
    {
        *last = (1u64 << rem) - 1;
    }
    out
}

/// Comparison operator for [`VmOp::CmpF64`], [`VmOp::CmpI64`], and [`VmOp::CmpBool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmCmpOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Register-based vectorized bytecode instruction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VmOp {
    LoadColF64 { col: usize, dst: u16 },
    LoadColI64 { col: usize, dst: u16 },
    LoadColBool { col: usize, dst: u16 },
    LoadConstF64 { val: f64, dst: u16 },
    LoadConstI64 { val: i64, dst: u16 },
    LoadConstBool { val: bool, dst: u16 },
    LoadConstNull { dst: u16, ty: VmType },
    CastI64ToF64 { src: u16, dst: u16 },
    CastF64ToI64 { src: u16, dst: u16 },
    CastBoolToI64 { src: u16, dst: u16 },
    CastBoolToF64 { src: u16, dst: u16 },
    AddF64 { lhs: u16, rhs: u16, dst: u16 },
    SubF64 { lhs: u16, rhs: u16, dst: u16 },
    MulF64 { lhs: u16, rhs: u16, dst: u16 },
    /// SQL-safe division: division by `0.0` (or `-0.0`) yields `NULL`, never Inf/panic.
    DivF64 { lhs: u16, rhs: u16, dst: u16 },
    /// SQL-safe modulo: modulo by `0.0` (or `-0.0`) yields `NULL`.
    ModF64 { lhs: u16, rhs: u16, dst: u16 },
    NegF64 { src: u16, dst: u16 },
    AbsF64 { src: u16, dst: u16 },
    RoundF64 { src: u16, digits: i32, dst: u16 },
    AddI64 { lhs: u16, rhs: u16, dst: u16 },
    SubI64 { lhs: u16, rhs: u16, dst: u16 },
    MulI64 { lhs: u16, rhs: u16, dst: u16 },
    /// Checked integer division: `rhs == 0` or `i64::MIN / -1` yields `NULL`, never panics.
    DivI64 { lhs: u16, rhs: u16, dst: u16 },
    /// Checked integer remainder: `rhs == 0` or `i64::MIN % -1` yields `NULL`, never panics.
    ModI64 { lhs: u16, rhs: u16, dst: u16 },
    NegI64 { src: u16, dst: u16 },
    AbsI64 { src: u16, dst: u16 },
    CmpF64 { op: VmCmpOp, lhs: u16, rhs: u16, dst: u16 },
    CmpI64 { op: VmCmpOp, lhs: u16, rhs: u16, dst: u16 },
    CmpBool { op: VmCmpOp, lhs: u16, rhs: u16, dst: u16 },
    And3vl { lhs: u16, rhs: u16, dst: u16 },
    Or3vl { lhs: u16, rhs: u16, dst: u16 },
    Not3vl { src: u16, dst: u16 },
    IsNull { src: u16, dst: u16 },
    IsNotNull { src: u16, dst: u16 },
    Coalesce { lhs: u16, rhs: u16, dst: u16 },
    CaseWhen { cond: u16, then_reg: u16, else_reg: u16, dst: u16 },
}

/// Compiled flat vectorized bytecode program.
#[derive(Debug, Clone)]
pub struct VmProgram {
    pub ops: Vec<VmOp>,
    pub reg_count: usize,
    pub result_reg: u16,
    pub result_type: VmType,
    pub reg_types: Vec<VmType>,
}

// ── AST -> Bytecode Compiler ─────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct CompiledVal {
    reg: u16,
    ty: VmType,
    is_untyped_null: bool,
}

struct Compiler<'a> {
    schema: &'a [(String, VmType)],
    ops: Vec<VmOp>,
    reg_types: Vec<VmType>,
}

impl<'a> Compiler<'a> {
    fn new(schema: &'a [(String, VmType)]) -> Self {
        Self {
            schema,
            ops: Vec::new(),
            reg_types: Vec::new(),
        }
    }

    fn alloc_reg(&mut self, ty: VmType) -> Option<u16> {
        if self.reg_types.len() >= MAX_VM_REGS {
            return None;
        }
        let r = self.reg_types.len() as u16;
        self.reg_types.push(ty);
        Some(r)
    }

    fn emit(&mut self, op: VmOp) -> Option<()> {
        if self.ops.len() >= MAX_VM_OPS {
            return None;
        }
        self.ops.push(op);
        Some(())
    }

    fn resolve_column(&self, name: &str) -> Option<(usize, VmType)> {
        // 1. Exact match
        if let Some((idx, (_, ty))) = self.schema.iter().enumerate().find(|(_, (n, _))| n == name) {
            return Some((idx, *ty));
        }
        // 2. Case-insensitive exact match
        if let Some((idx, (_, ty))) = self
            .schema
            .iter()
            .enumerate()
            .find(|(_, (n, _))| n.eq_ignore_ascii_case(name))
        {
            return Some((idx, *ty));
        }
        // 3. Qualified `table.col` fallback to bare `col` (only if unique)
        if let Some((_, bare)) = name.rsplit_once('.') {
            let mut found = None;
            for (idx, (n, ty)) in self.schema.iter().enumerate() {
                if n.eq_ignore_ascii_case(bare) {
                    if found.is_some() {
                        return None; // ambiguous
                    }
                    found = Some((idx, *ty));
                }
            }
            return found;
        }
        None
    }

    fn coerce_to(&mut self, val: CompiledVal, target: VmType) -> Option<u16> {
        if val.ty == target {
            return Some(val.reg);
        }
        if val.is_untyped_null {
            let dst = self.alloc_reg(target)?;
            self.emit(VmOp::LoadConstNull { dst, ty: target })?;
            return Some(dst);
        }
        match (val.ty, target) {
            (VmType::I64, VmType::F64) => {
                let dst = self.alloc_reg(VmType::F64)?;
                self.emit(VmOp::CastI64ToF64 { src: val.reg, dst })?;
                Some(dst)
            }
            (VmType::F64, VmType::I64) => {
                let dst = self.alloc_reg(VmType::I64)?;
                self.emit(VmOp::CastF64ToI64 { src: val.reg, dst })?;
                Some(dst)
            }
            (VmType::Bool, VmType::I64) => {
                let dst = self.alloc_reg(VmType::I64)?;
                self.emit(VmOp::CastBoolToI64 { src: val.reg, dst })?;
                Some(dst)
            }
            (VmType::Bool, VmType::F64) => {
                let dst = self.alloc_reg(VmType::F64)?;
                self.emit(VmOp::CastBoolToF64 { src: val.reg, dst })?;
                Some(dst)
            }
            _ => None,
        }
    }

    /// Unify two value types for binary operations / CASE / COALESCE.
    fn unify_types(a: CompiledVal, b: CompiledVal) -> Option<VmType> {
        if a.is_untyped_null && b.is_untyped_null {
            return Some(VmType::F64);
        }
        if a.is_untyped_null {
            return Some(b.ty);
        }
        if b.is_untyped_null {
            return Some(a.ty);
        }
        match (a.ty, b.ty) {
            (VmType::F64, VmType::F64)
            | (VmType::F64, VmType::I64)
            | (VmType::I64, VmType::F64) => Some(VmType::F64),
            (VmType::I64, VmType::I64) => Some(VmType::I64),
            (VmType::Bool, VmType::Bool) => Some(VmType::Bool),
            _ => None,
        }
    }

    fn compile(&mut self, expr: &Expr, depth: usize) -> Option<CompiledVal> {
        if depth > MAX_COMPILE_DEPTH {
            return None;
        }
        match expr {
            Expr::Literal(lit) => match lit {
                Literal::Float(v) => {
                    let dst = self.alloc_reg(VmType::F64)?;
                    self.emit(VmOp::LoadConstF64 { val: *v, dst })?;
                    Some(CompiledVal {
                        reg: dst,
                        ty: VmType::F64,
                        is_untyped_null: false,
                    })
                }
                Literal::Int(v) => {
                    let dst = self.alloc_reg(VmType::I64)?;
                    self.emit(VmOp::LoadConstI64 { val: *v, dst })?;
                    Some(CompiledVal {
                        reg: dst,
                        ty: VmType::I64,
                        is_untyped_null: false,
                    })
                }
                Literal::UInt(_) => None,
                Literal::Bool(v) => {
                    let dst = self.alloc_reg(VmType::Bool)?;
                    self.emit(VmOp::LoadConstBool { val: *v, dst })?;
                    Some(CompiledVal {
                        reg: dst,
                        ty: VmType::Bool,
                        is_untyped_null: false,
                    })
                }
                Literal::Null => {
                    let dst = self.alloc_reg(VmType::F64)?;
                    self.emit(VmOp::LoadConstNull {
                        dst,
                        ty: VmType::F64,
                    })?;
                    Some(CompiledVal {
                        reg: dst,
                        ty: VmType::F64,
                        is_untyped_null: true,
                    })
                }
                Literal::Str(_) => None,
            },
            Expr::Column(name) => {
                let (col, ty) = self.resolve_column(name)?;
                let dst = self.alloc_reg(ty)?;
                let op = match ty {
                    VmType::F64 => VmOp::LoadColF64 { col, dst },
                    VmType::I64 => VmOp::LoadColI64 { col, dst },
                    VmType::Bool => VmOp::LoadColBool { col, dst },
                };
                self.emit(op)?;
                Some(CompiledVal {
                    reg: dst,
                    ty,
                    is_untyped_null: false,
                })
            }
            Expr::UnaryNeg(inner) => {
                let v = self.compile(inner, depth + 1)?;
                if v.is_untyped_null {
                    return Some(v);
                }
                match v.ty {
                    VmType::F64 => {
                        let dst = self.alloc_reg(VmType::F64)?;
                        self.emit(VmOp::NegF64 { src: v.reg, dst })?;
                        Some(CompiledVal {
                            reg: dst,
                            ty: VmType::F64,
                            is_untyped_null: false,
                        })
                    }
                    VmType::I64 => {
                        let dst = self.alloc_reg(VmType::I64)?;
                        self.emit(VmOp::NegI64 { src: v.reg, dst })?;
                        Some(CompiledVal {
                            reg: dst,
                            ty: VmType::I64,
                            is_untyped_null: false,
                        })
                    }
                    VmType::Bool => None,
                }
            }
            Expr::Not(inner) => {
                let v = self.compile(inner, depth + 1)?;
                if v.is_untyped_null {
                    let dst = self.alloc_reg(VmType::Bool)?;
                    self.emit(VmOp::LoadConstNull {
                        dst,
                        ty: VmType::Bool,
                    })?;
                    return Some(CompiledVal {
                        reg: dst,
                        ty: VmType::Bool,
                        is_untyped_null: false,
                    });
                }
                if v.ty != VmType::Bool {
                    return None;
                }
                let dst = self.alloc_reg(VmType::Bool)?;
                self.emit(VmOp::Not3vl { src: v.reg, dst })?;
                Some(CompiledVal {
                    reg: dst,
                    ty: VmType::Bool,
                    is_untyped_null: false,
                })
            }
            Expr::IsNull { expr, negated } => {
                let v = self.compile(expr, depth + 1)?;
                let dst = self.alloc_reg(VmType::Bool)?;
                let op = if *negated {
                    VmOp::IsNotNull { src: v.reg, dst }
                } else {
                    VmOp::IsNull { src: v.reg, dst }
                };
                self.emit(op)?;
                Some(CompiledVal {
                    reg: dst,
                    ty: VmType::Bool,
                    is_untyped_null: false,
                })
            }
            Expr::Cast { expr, target_type } => {
                let v = self.compile(expr, depth + 1)?;
                let target = parse_cast_vm_type(target_type)?;
                let reg = self.coerce_to(v, target)?;
                Some(CompiledVal {
                    reg,
                    ty: target,
                    is_untyped_null: false,
                })
            }
            Expr::Binary { left, op, right } => self.compile_binary(left, *op, right, depth + 1),
            Expr::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let v = self.compile(expr, depth + 1)?;
                let lo = self.compile(low, depth + 1)?;
                let hi = self.compile(high, depth + 1)?;

                let ge = self.emit_cmp(VmCmpOp::Ge, v, lo)?;
                let le = self.emit_cmp(VmCmpOp::Le, v, hi)?;
                let and_dst = self.alloc_reg(VmType::Bool)?;
                self.emit(VmOp::And3vl {
                    lhs: ge,
                    rhs: le,
                    dst: and_dst,
                })?;
                if *negated {
                    let not_dst = self.alloc_reg(VmType::Bool)?;
                    self.emit(VmOp::Not3vl {
                        src: and_dst,
                        dst: not_dst,
                    })?;
                    Some(CompiledVal {
                        reg: not_dst,
                        ty: VmType::Bool,
                        is_untyped_null: false,
                    })
                } else {
                    Some(CompiledVal {
                        reg: and_dst,
                        ty: VmType::Bool,
                        is_untyped_null: false,
                    })
                }
            }
            Expr::InList { expr, list } => self.compile_in_list(expr, list, false, depth + 1),
            Expr::NotInList { expr, list } => self.compile_in_list(expr, list, true, depth + 1),
            Expr::Case {
                operand,
                branches,
                else_expr,
            } => {
                if operand.is_some() {
                    return None;
                }
                if branches.is_empty() {
                    return match else_expr {
                        Some(e) => self.compile(e, depth + 1),
                        None => self.compile(&Expr::Literal(Literal::Null), depth + 1),
                    };
                }
                let mut compiled_branches = Vec::with_capacity(branches.len());
                for (cond_expr, then_expr) in branches {
                    let c = self.compile(cond_expr, depth + 1)?;
                    let cond_reg = if c.is_untyped_null {
                        let dst = self.alloc_reg(VmType::Bool)?;
                        self.emit(VmOp::LoadConstNull {
                            dst,
                            ty: VmType::Bool,
                        })?;
                        dst
                    } else if c.ty == VmType::Bool {
                        c.reg
                    } else {
                        return None;
                    };
                    let t = self.compile(then_expr, depth + 1)?;
                    compiled_branches.push((cond_reg, t));
                }
                let else_val = match else_expr {
                    Some(e) => self.compile(e, depth + 1)?,
                    None => self.compile(&Expr::Literal(Literal::Null), depth + 1)?,
                };

                // Compute unified result type across all THEN branches and ELSE.
                let mut unified: Option<VmType> = if else_val.is_untyped_null {
                    None
                } else {
                    Some(else_val.ty)
                };
                for &(_, t) in &compiled_branches {
                    if t.is_untyped_null {
                        continue;
                    }
                    unified = match unified {
                        None => Some(t.ty),
                        Some(cur) => match (cur, t.ty) {
                            (VmType::F64, VmType::F64)
                            | (VmType::F64, VmType::I64)
                            | (VmType::I64, VmType::F64) => Some(VmType::F64),
                            (VmType::I64, VmType::I64) => Some(VmType::I64),
                            (VmType::Bool, VmType::Bool) => Some(VmType::Bool),
                            _ => return None,
                        },
                    };
                }
                let target_ty = unified.unwrap_or(VmType::F64);
                let mut acc_reg = self.coerce_to(else_val, target_ty)?;
                for (cond_reg, t) in compiled_branches.into_iter().rev() {
                    let then_reg = self.coerce_to(t, target_ty)?;
                    let dst = self.alloc_reg(target_ty)?;
                    self.emit(VmOp::CaseWhen {
                        cond: cond_reg,
                        then_reg,
                        else_reg: acc_reg,
                        dst,
                    })?;
                    acc_reg = dst;
                }
                Some(CompiledVal {
                    reg: acc_reg,
                    ty: target_ty,
                    is_untyped_null: unified.is_none(),
                })
            }
            Expr::Function { name, args } => self.compile_function(name, args, depth + 1),
            // Unsupported constructs cleanly fall back to the existing AST evaluator.
            Expr::JsonExtract { .. }
            | Expr::Lambda { .. }
            | Expr::CountDistinct(_)
            | Expr::Ordinal(_)
            | Expr::Window { .. }
            | Expr::InSubquery { .. }
            | Expr::NotInSubquery { .. }
            | Expr::Exists(_)
            | Expr::ScalarSubquery(_)
            | Expr::Matches(_)
            | Expr::SimilarTo { .. }
            | Expr::Trajectory(_)
            | Expr::QualifiedTrajectory(_) => None,
        }
    }

    fn compile_binary(
        &mut self,
        left: &Expr,
        op: BinOp,
        right: &Expr,
        depth: usize,
    ) -> Option<CompiledVal> {
        let l = self.compile(left, depth)?;
        let r = self.compile(right, depth)?;

        match op {
            BinOp::And | BinOp::Or => {
                let lr = if l.is_untyped_null {
                    self.coerce_to(l, VmType::Bool)?
                } else if l.ty == VmType::Bool {
                    l.reg
                } else {
                    return None;
                };
                let rr = if r.is_untyped_null {
                    self.coerce_to(r, VmType::Bool)?
                } else if r.ty == VmType::Bool {
                    r.reg
                } else {
                    return None;
                };
                let dst = self.alloc_reg(VmType::Bool)?;
                let vm_op = if op == BinOp::And {
                    VmOp::And3vl {
                        lhs: lr,
                        rhs: rr,
                        dst,
                    }
                } else {
                    VmOp::Or3vl {
                        lhs: lr,
                        rhs: rr,
                        dst,
                    }
                };
                self.emit(vm_op)?;
                Some(CompiledVal {
                    reg: dst,
                    ty: VmType::Bool,
                    is_untyped_null: false,
                })
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                if l.is_untyped_null || r.is_untyped_null {
                    let ty = Self::unify_types(l, r)?;
                    if ty == VmType::Bool {
                        return None;
                    }
                    let out_ty = if op == BinOp::Div { VmType::F64 } else { ty };
                    let dst = self.alloc_reg(out_ty)?;
                    self.emit(VmOp::LoadConstNull { dst, ty: out_ty })?;
                    return Some(CompiledVal {
                        reg: dst,
                        ty: out_ty,
                        is_untyped_null: l.is_untyped_null && r.is_untyped_null,
                    });
                }
                let ty = Self::unify_types(l, r)?;
                if ty == VmType::Bool {
                    return None;
                }
                if op == BinOp::Div {
                    // Always evaluate SQL `/` in F64 so integer literals/columns/CASTs match
                    // `eval_arithmetic` (e.g. `1 / 2 = 0.5`, never truncated to `0`).
                    let lr = self.coerce_to(l, VmType::F64)?;
                    let rr = self.coerce_to(r, VmType::F64)?;
                    let dst = self.alloc_reg(VmType::F64)?;
                    self.emit(VmOp::DivF64 { lhs: lr, rhs: rr, dst })?;
                    return Some(CompiledVal {
                        reg: dst,
                        ty: VmType::F64,
                        is_untyped_null: false,
                    });
                }
                match ty {
                    VmType::F64 => {
                        let lr = self.coerce_to(l, VmType::F64)?;
                        let rr = self.coerce_to(r, VmType::F64)?;
                        let dst = self.alloc_reg(VmType::F64)?;
                        let vm_op = match op {
                            BinOp::Add => VmOp::AddF64 { lhs: lr, rhs: rr, dst },
                            BinOp::Sub => VmOp::SubF64 { lhs: lr, rhs: rr, dst },
                            BinOp::Mul => VmOp::MulF64 { lhs: lr, rhs: rr, dst },
                            BinOp::Mod => VmOp::ModF64 { lhs: lr, rhs: rr, dst },
                            _ => return None,
                        };
                        self.emit(vm_op)?;
                        Some(CompiledVal {
                            reg: dst,
                            ty: VmType::F64,
                            is_untyped_null: false,
                        })
                    }
                    VmType::I64 => {
                        let dst = self.alloc_reg(VmType::I64)?;
                        let vm_op = match op {
                            BinOp::Add => VmOp::AddI64 { lhs: l.reg, rhs: r.reg, dst },
                            BinOp::Sub => VmOp::SubI64 { lhs: l.reg, rhs: r.reg, dst },
                            BinOp::Mul => VmOp::MulI64 { lhs: l.reg, rhs: r.reg, dst },
                            BinOp::Mod => VmOp::ModI64 { lhs: l.reg, rhs: r.reg, dst },
                            _ => return None,
                        };
                        self.emit(vm_op)?;
                        Some(CompiledVal {
                            reg: dst,
                            ty: VmType::I64,
                            is_untyped_null: false,
                        })
                    }
                    VmType::Bool => None,
                }
            }
            BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let cmp_op = match op {
                    BinOp::Eq => VmCmpOp::Eq,
                    BinOp::Neq => VmCmpOp::Neq,
                    BinOp::Lt => VmCmpOp::Lt,
                    BinOp::Le => VmCmpOp::Le,
                    BinOp::Gt => VmCmpOp::Gt,
                    BinOp::Ge => VmCmpOp::Ge,
                    _ => return None,
                };
                let dst = self.emit_cmp(cmp_op, l, r)?;
                Some(CompiledVal {
                    reg: dst,
                    ty: VmType::Bool,
                    is_untyped_null: false,
                })
            }
            BinOp::Like
            | BinOp::ILike
            | BinOp::NotLike
            | BinOp::NotILike
            | BinOp::Regex
            | BinOp::IRegex
            | BinOp::NotRegex
            | BinOp::NotIRegex
            | BinOp::Concat => None,
        }
    }

    fn emit_cmp(&mut self, op: VmCmpOp, l: CompiledVal, r: CompiledVal) -> Option<u16> {
        if l.is_untyped_null || r.is_untyped_null {
            // Strict SQL 3VL: any comparison against literal NULL produces UNKNOWN.
            let dst = self.alloc_reg(VmType::Bool)?;
            self.emit(VmOp::LoadConstNull {
                dst,
                ty: VmType::Bool,
            })?;
            return Some(dst);
        }
        let ty = Self::unify_types(l, r)?;
        let dst = self.alloc_reg(VmType::Bool)?;
        match ty {
            VmType::F64 => {
                let lr = self.coerce_to(l, VmType::F64)?;
                let rr = self.coerce_to(r, VmType::F64)?;
                self.emit(VmOp::CmpF64 {
                    op,
                    lhs: lr,
                    rhs: rr,
                    dst,
                })?;
            }
            VmType::I64 => {
                self.emit(VmOp::CmpI64 {
                    op,
                    lhs: l.reg,
                    rhs: r.reg,
                    dst,
                })?;
            }
            VmType::Bool => {
                self.emit(VmOp::CmpBool {
                    op,
                    lhs: l.reg,
                    rhs: r.reg,
                    dst,
                })?;
            }
        }
        Some(dst)
    }

    fn compile_in_list(
        &mut self,
        expr: &Expr,
        list: &[Literal],
        negated: bool,
        depth: usize,
    ) -> Option<CompiledVal> {
        let target = self.compile(expr, depth)?;
        if list.is_empty() {
            let dst = self.alloc_reg(VmType::Bool)?;
            self.emit(VmOp::LoadConstBool { val: negated, dst })?;
            return Some(CompiledVal {
                reg: dst,
                ty: VmType::Bool,
                is_untyped_null: false,
            });
        }
        if list.len() > 64 {
            return None;
        }
        let mut acc: Option<u16> = None;
        for lit in list {
            let lv = self.compile(&Expr::Literal(lit.clone()), depth + 1)?;
            let eq_reg = self.emit_cmp(VmCmpOp::Eq, target, lv)?;
            acc = match acc {
                None => Some(eq_reg),
                Some(prev) => {
                    let dst = self.alloc_reg(VmType::Bool)?;
                    self.emit(VmOp::Or3vl {
                        lhs: prev,
                        rhs: eq_reg,
                        dst,
                    })?;
                    Some(dst)
                }
            };
        }
        let mut out = acc?;
        if negated {
            let dst = self.alloc_reg(VmType::Bool)?;
            self.emit(VmOp::Not3vl { src: out, dst })?;
            out = dst;
        }
        Some(CompiledVal {
            reg: out,
            ty: VmType::Bool,
            is_untyped_null: false,
        })
    }

    fn compile_function(&mut self, name: &str, args: &[Expr], depth: usize) -> Option<CompiledVal> {
        match name.to_ascii_uppercase().as_str() {
            "ABS" => {
                if args.len() != 1 {
                    return None;
                }
                let v = self.compile(&args[0], depth)?;
                if v.is_untyped_null {
                    return Some(v);
                }
                match v.ty {
                    VmType::F64 => {
                        let dst = self.alloc_reg(VmType::F64)?;
                        self.emit(VmOp::AbsF64 { src: v.reg, dst })?;
                        Some(CompiledVal {
                            reg: dst,
                            ty: VmType::F64,
                            is_untyped_null: false,
                        })
                    }
                    VmType::I64 => {
                        let dst = self.alloc_reg(VmType::I64)?;
                        self.emit(VmOp::AbsI64 { src: v.reg, dst })?;
                        Some(CompiledVal {
                            reg: dst,
                            ty: VmType::I64,
                            is_untyped_null: false,
                        })
                    }
                    VmType::Bool => None,
                }
            }
            "ROUND" => {
                if args.is_empty() || args.len() > 2 {
                    return None;
                }
                let digits: i32 = match args.get(1) {
                    None => 0,
                    Some(Expr::Literal(Literal::Int(d))) => (*d).clamp(0, 10) as i32,
                    Some(Expr::UnaryNeg(inner)) => match inner.as_ref() {
                        Expr::Literal(Literal::Int(_)) => 0,
                        _ => return None,
                    },
                    _ => return None,
                };
                let v = self.compile(&args[0], depth)?;
                if v.is_untyped_null {
                    let dst = self.alloc_reg(VmType::F64)?;
                    self.emit(VmOp::LoadConstNull {
                        dst,
                        ty: VmType::F64,
                    })?;
                    return Some(CompiledVal {
                        reg: dst,
                        ty: VmType::F64,
                        is_untyped_null: false,
                    });
                }
                let src = match v.ty {
                    VmType::F64 => v.reg,
                    VmType::I64 => self.coerce_to(v, VmType::F64)?,
                    VmType::Bool => return None,
                };
                let dst = self.alloc_reg(VmType::F64)?;
                self.emit(VmOp::RoundF64 { src, digits, dst })?;
                Some(CompiledVal {
                    reg: dst,
                    ty: VmType::F64,
                    is_untyped_null: false,
                })
            }
            "COALESCE" | "IFNULL" => {
                if args.is_empty() {
                    return None;
                }
                let mut compiled = Vec::with_capacity(args.len());
                let mut unified: Option<VmType> = None;
                for arg in args {
                    let v = self.compile(arg, depth)?;
                    if !v.is_untyped_null {
                        unified = match unified {
                            None => Some(v.ty),
                            Some(cur) => match (cur, v.ty) {
                                (VmType::F64, VmType::F64)
                                | (VmType::F64, VmType::I64)
                                | (VmType::I64, VmType::F64) => Some(VmType::F64),
                                (VmType::I64, VmType::I64) => Some(VmType::I64),
                                (VmType::Bool, VmType::Bool) => Some(VmType::Bool),
                                _ => return None,
                            },
                        };
                    }
                    compiled.push(v);
                }
                let target_ty = unified.unwrap_or(VmType::F64);
                let mut iter = compiled.into_iter();
                let first = iter.next()?;
                let mut acc_reg = self.coerce_to(first, target_ty)?;
                for item in iter {
                    let rhs = self.coerce_to(item, target_ty)?;
                    let dst = self.alloc_reg(target_ty)?;
                    self.emit(VmOp::Coalesce {
                        lhs: acc_reg,
                        rhs,
                        dst,
                    })?;
                    acc_reg = dst;
                }
                Some(CompiledVal {
                    reg: acc_reg,
                    ty: target_ty,
                    is_untyped_null: unified.is_none(),
                })
            }
            "IF" => {
                if args.len() != 3 {
                    return None;
                }
                let cond = self.compile(&args[0], depth)?;
                let cond_reg = if cond.is_untyped_null {
                    self.coerce_to(cond, VmType::Bool)?
                } else if cond.ty == VmType::Bool {
                    cond.reg
                } else {
                    return None;
                };
                let t = self.compile(&args[1], depth)?;
                let e = self.compile(&args[2], depth)?;
                let target_ty = Self::unify_types(t, e)?;
                let then_reg = self.coerce_to(t, target_ty)?;
                let else_reg = self.coerce_to(e, target_ty)?;
                let dst = self.alloc_reg(target_ty)?;
                self.emit(VmOp::CaseWhen {
                    cond: cond_reg,
                    then_reg,
                    else_reg,
                    dst,
                })?;
                Some(CompiledVal {
                    reg: dst,
                    ty: target_ty,
                    is_untyped_null: t.is_untyped_null && e.is_untyped_null,
                })
            }
            _ => None,
        }
    }
}

fn parse_cast_vm_type(target_type: &str) -> Option<VmType> {
    use crate::storage::custom_tables::CustomColType;
    let parsed = CustomColType::parse_ch_type(target_type).ok()?;
    let mut base = &parsed;
    while let CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) = base {
        base = inner;
    }
    match base {
        CustomColType::Float32 | CustomColType::Float64 => Some(VmType::F64),
        CustomColType::Int8
        | CustomColType::Int16
        | CustomColType::Int32
        | CustomColType::Int64 => Some(VmType::I64),
        CustomColType::Bool => Some(VmType::Bool),
        _ => None,
    }
}

/// Compile a SQL [`Expr`] AST into a vectorized bytecode [`VmProgram`].
///
/// Returns `None` if the expression uses unsupported constructs (subqueries, UDFs, regexes,
/// strings, missing columns) or exceeds bytecode safety limits (`MAX_VM_OPS` / `MAX_VM_REGS`),
/// allowing callers to fall back seamlessly to the AST evaluator.
pub fn compile_expr(expr: &Expr, schema: &[(String, VmType)]) -> Option<VmProgram> {
    let mut compiler = Compiler::new(schema);
    let out = compiler.compile(expr, 0)?;
    Some(VmProgram {
        ops: compiler.ops,
        reg_count: compiler.reg_types.len(),
        result_reg: out.reg,
        result_type: out.ty,
        reg_types: compiler.reg_types,
    })
}

// ── L1-Resident Vectorized Evaluator ─────────────────────────────────────────────────────────────

/// Typed L1-resident register storage for a single tile of `<= VM_BATCH_SIZE` rows.
enum RegSlot {
    F64 {
        data: Vec<f64>,
        valid: [u64; VM_BITMAP_WORDS],
    },
    I64 {
        data: Vec<i64>,
        valid: [u64; VM_BITMAP_WORDS],
    },
    Bool {
        /// Bit `i == 1` means `TRUE` (when `valid` bit `i == 1`).
        bits: [u64; VM_BITMAP_WORDS],
        /// Bit `i == 1` means known (`TRUE` or `FALSE`); `0` means SQL `UNKNOWN/NULL`.
        valid: [u64; VM_BITMAP_WORDS],
    },
}

impl RegSlot {
    fn new(ty: VmType, len: usize) -> Self {
        match ty {
            VmType::F64 => Self::F64 {
                data: vec![0.0; len],
                valid: [0u64; VM_BITMAP_WORDS],
            },
            VmType::I64 => Self::I64 {
                data: vec![0i64; len],
                valid: [0u64; VM_BITMAP_WORDS],
            },
            VmType::Bool => Self::Bool {
                bits: [0u64; VM_BITMAP_WORDS],
                valid: [0u64; VM_BITMAP_WORDS],
            },
        }
    }

    #[inline]
    fn valid_words(&self) -> &[u64; VM_BITMAP_WORDS] {
        match self {
            RegSlot::F64 { valid, .. }
            | RegSlot::I64 { valid, .. }
            | RegSlot::Bool { valid, .. } => valid,
        }
    }
}

#[inline]
fn tile_valid_mask(len: usize) -> [u64; VM_BITMAP_WORDS] {
    let mut mask = [0u64; VM_BITMAP_WORDS];
    let full = len / 64;
    for w in mask.iter_mut().take(full) {
        *w = u64::MAX;
    }
    let rem = len & 63;
    if rem > 0 {
        mask[full] = (1u64 << rem) - 1;
    }
    mask
}

#[inline]
fn is_valid_bit(valid: &[u64; VM_BITMAP_WORDS], i: usize) -> bool {
    ((valid[i >> 6] >> (i & 63)) & 1) != 0
}

#[inline]
fn set_bit(words: &mut [u64; VM_BITMAP_WORDS], i: usize) {
    words[i >> 6] |= 1u64 << (i & 63);
}

#[inline]
fn clear_bit(words: &mut [u64; VM_BITMAP_WORDS], i: usize) {
    words[i >> 6] &= !(1u64 << (i & 63));
}

#[inline]
fn cmp_f64(op: VmCmpOp, a: f64, b: f64) -> bool {
    // Strict IEEE-754 comparison semantics:
    // NaN == NaN -> false, NaN != NaN -> true, all ordered ops with NaN -> false.
    match op {
        VmCmpOp::Eq => a == b,
        VmCmpOp::Neq => a != b,
        VmCmpOp::Lt => a < b,
        VmCmpOp::Le => a <= b,
        VmCmpOp::Gt => a > b,
        VmCmpOp::Ge => a >= b,
    }
}

#[inline]
fn cmp_i64(op: VmCmpOp, a: i64, b: i64) -> bool {
    match op {
        VmCmpOp::Eq => a == b,
        VmCmpOp::Neq => a != b,
        VmCmpOp::Lt => a < b,
        VmCmpOp::Le => a <= b,
        VmCmpOp::Gt => a > b,
        VmCmpOp::Ge => a >= b,
    }
}

#[inline]
fn cmp_bool(op: VmCmpOp, a: bool, b: bool) -> bool {
    match op {
        VmCmpOp::Eq => a == b,
        VmCmpOp::Neq => a != b,
        VmCmpOp::Lt => !a && b,
        VmCmpOp::Le => a <= b,
        VmCmpOp::Gt => a && !b,
        VmCmpOp::Ge => a >= b,
    }
}

struct EvalScratch {
    f64_buf: Vec<f64>,
    i64_buf: Vec<i64>,
}

impl EvalScratch {
    fn new(tile_cap: usize) -> Self {
        Self {
            f64_buf: vec![0.0; tile_cap],
            i64_buf: vec![0; tile_cap],
        }
    }
}

impl VmProgram {
    /// Execute this compiled program over a single L1 tile `[row_offset .. row_offset + len)`
    /// (`len <= VM_BATCH_SIZE`) and populate `regs` with ZERO per-instruction heap allocations.
    fn execute_tile(
        &self,
        batch: &VmColumnBatch,
        row_offset: usize,
        len: usize,
        regs: &mut [RegSlot],
        scratch: &mut EvalScratch,
    ) {
        debug_assert!(len <= VM_BATCH_SIZE);
        debug_assert_eq!(row_offset % 64, 0);
        let word_offset = row_offset / 64;
        let words = len.div_ceil(64);
        let all_mask = tile_valid_mask(len);

        for &op in &self.ops {
            match op {
                VmOp::LoadColF64 { col, dst } => {
                    let RegSlot::F64 { data, valid } = &mut regs[dst as usize] else {
                        continue;
                    };
                    *valid = [0u64; VM_BITMAP_WORDS];
                    if let Some(c) = batch.columns.get(col)
                        && let VmColumnData::Float64(src) = &c.data
                    {
                        let avail = src.len().saturating_sub(row_offset).min(len);
                        data[..avail].copy_from_slice(&src[row_offset..row_offset + avail]);
                        data[avail..len].fill(0.0);
                        let col_mask = tile_valid_mask(avail);
                        for w in 0..words {
                            let vw = c.validity.get(word_offset + w).copied().unwrap_or(0);
                            valid[w] = vw & col_mask[w];
                        }
                    }
                }
                VmOp::LoadColI64 { col, dst } => {
                    let RegSlot::I64 { data, valid } = &mut regs[dst as usize] else {
                        continue;
                    };
                    *valid = [0u64; VM_BITMAP_WORDS];
                    if let Some(c) = batch.columns.get(col)
                        && let VmColumnData::Int64(src) = &c.data
                    {
                        let avail = src.len().saturating_sub(row_offset).min(len);
                        data[..avail].copy_from_slice(&src[row_offset..row_offset + avail]);
                        data[avail..len].fill(0);
                        let col_mask = tile_valid_mask(avail);
                        for w in 0..words {
                            let vw = c.validity.get(word_offset + w).copied().unwrap_or(0);
                            valid[w] = vw & col_mask[w];
                        }
                    }
                }
                VmOp::LoadColBool { col, dst } => {
                    let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] else {
                        continue;
                    };
                    *bits = [0u64; VM_BITMAP_WORDS];
                    *valid = [0u64; VM_BITMAP_WORDS];
                    if let Some(c) = batch.columns.get(col)
                        && let VmColumnData::Bool(src) = &c.data
                    {
                        let avail = src.len().saturating_sub(row_offset).min(len);
                        let col_mask = tile_valid_mask(avail);
                        for w in 0..words {
                            let vw = c.validity.get(word_offset + w).copied().unwrap_or(0);
                            valid[w] = vw & col_mask[w];
                        }
                        for i in 0..avail {
                            if src[row_offset + i] != 0 && is_valid_bit(valid, i) {
                                set_bit(bits, i);
                            }
                        }
                    }
                }
                VmOp::LoadConstF64 { val, dst } => {
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        data[..len].fill(val);
                        *valid = all_mask;
                    }
                }
                VmOp::LoadConstI64 { val, dst } => {
                    if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                        data[..len].fill(val);
                        *valid = all_mask;
                    }
                }
                VmOp::LoadConstBool { val, dst } => {
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        *valid = all_mask;
                        *bits = if val { all_mask } else { [0u64; VM_BITMAP_WORDS] };
                    }
                }
                VmOp::LoadConstNull { dst, .. } => match &mut regs[dst as usize] {
                    RegSlot::F64 { valid, .. } | RegSlot::I64 { valid, .. } => {
                        *valid = [0u64; VM_BITMAP_WORDS];
                    }
                    RegSlot::Bool { bits, valid } => {
                        *bits = [0u64; VM_BITMAP_WORDS];
                        *valid = [0u64; VM_BITMAP_WORDS];
                    }
                },
                VmOp::CastI64ToF64 { src, dst } => {
                    let src_valid = match &regs[src as usize] {
                        RegSlot::I64 { data, valid } => {
                            for (dst_v, &src_v) in scratch.f64_buf.iter_mut().zip(data.iter()).take(len) {
                                *dst_v = src_v as f64;
                            }
                            *valid
                        }
                        _ => continue,
                    };
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.f64_buf);
                        *valid = src_valid;
                    }
                }
                VmOp::CastF64ToI64 { src, dst } => {
                    let mut out_valid = match &regs[src as usize] {
                        RegSlot::F64 { data, valid } => {
                            let mut v = *valid;
                            for (i, (&x, dst_v)) in
                                data.iter().zip(scratch.i64_buf.iter_mut()).take(len).enumerate()
                            {
                                if is_valid_bit(valid, i) && x.is_finite() {
                                    *dst_v = x as i64;
                                } else {
                                    *dst_v = 0;
                                    clear_bit(&mut v, i);
                                }
                            }
                            v
                        }
                        _ => continue,
                    };
                    out_valid[words..VM_BITMAP_WORDS].fill(0);
                    if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.i64_buf);
                        *valid = out_valid;
                    }
                }
                VmOp::CastBoolToI64 { src, dst } => {
                    let (src_bits, src_valid) = match &regs[src as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                        *valid = src_valid;
                        for (i, dst_v) in data.iter_mut().take(len).enumerate() {
                            *dst_v = if is_valid_bit(&src_bits, i) { 1 } else { 0 };
                        }
                    }
                }
                VmOp::CastBoolToF64 { src, dst } => {
                    let (src_bits, src_valid) = match &regs[src as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        *valid = src_valid;
                        for (i, dst_v) in data.iter_mut().take(len).enumerate() {
                            *dst_v = if is_valid_bit(&src_bits, i) { 1.0 } else { 0.0 };
                        }
                    }
                }
                VmOp::AddF64 { lhs, rhs, dst }
                | VmOp::SubF64 { lhs, rhs, dst }
                | VmOp::MulF64 { lhs, rhs, dst }
                | VmOp::DivF64 { lhs, rhs, dst }
                | VmOp::ModF64 { lhs, rhs, dst } => {
                    let out_valid = match (&regs[lhs as usize], &regs[rhs as usize]) {
                        (
                            RegSlot::F64 {
                                data: l_data,
                                valid: l_valid,
                            },
                            RegSlot::F64 {
                                data: r_data,
                                valid: r_valid,
                            },
                        ) => {
                            let mut v = [0u64; VM_BITMAP_WORDS];
                            for w in 0..words {
                                v[w] = l_valid[w] & r_valid[w] & all_mask[w];
                            }
                            match op {
                                VmOp::AddF64 { .. } => {
                                    for i in 0..len {
                                        if !is_valid_bit(&v, i) {
                                            scratch.f64_buf[i] = 0.0;
                                            continue;
                                        }
                                        let res = l_data[i] + r_data[i];
                                        if !res.is_finite() {
                                            scratch.f64_buf[i] = 0.0;
                                            clear_bit(&mut v, i);
                                        } else {
                                            scratch.f64_buf[i] = res;
                                        }
                                    }
                                }
                                VmOp::SubF64 { .. } => {
                                    for i in 0..len {
                                        if !is_valid_bit(&v, i) {
                                            scratch.f64_buf[i] = 0.0;
                                            continue;
                                        }
                                        let res = l_data[i] - r_data[i];
                                        if !res.is_finite() {
                                            scratch.f64_buf[i] = 0.0;
                                            clear_bit(&mut v, i);
                                        } else {
                                            scratch.f64_buf[i] = res;
                                        }
                                    }
                                }
                                VmOp::MulF64 { .. } => {
                                    for i in 0..len {
                                        if !is_valid_bit(&v, i) {
                                            scratch.f64_buf[i] = 0.0;
                                            continue;
                                        }
                                        let res = l_data[i] * r_data[i];
                                        if !res.is_finite() {
                                            scratch.f64_buf[i] = 0.0;
                                            clear_bit(&mut v, i);
                                        } else {
                                            scratch.f64_buf[i] = res;
                                        }
                                    }
                                }
                                VmOp::DivF64 { .. } => {
                                    for i in 0..len {
                                        let denom = r_data[i];
                                        if !is_valid_bit(&v, i) || denom == 0.0 {
                                            scratch.f64_buf[i] = 0.0;
                                            clear_bit(&mut v, i);
                                        } else {
                                            let res = l_data[i] / denom;
                                            if !res.is_finite() {
                                                scratch.f64_buf[i] = 0.0;
                                                clear_bit(&mut v, i);
                                            } else {
                                                scratch.f64_buf[i] = res;
                                            }
                                        }
                                    }
                                }
                                VmOp::ModF64 { .. } => {
                                    for i in 0..len {
                                        let denom = r_data[i];
                                        if !is_valid_bit(&v, i) || denom == 0.0 {
                                            scratch.f64_buf[i] = 0.0;
                                            clear_bit(&mut v, i);
                                        } else {
                                            let res = l_data[i] % denom;
                                            if !res.is_finite() {
                                                scratch.f64_buf[i] = 0.0;
                                                clear_bit(&mut v, i);
                                            } else {
                                                scratch.f64_buf[i] = res;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                            v
                        }
                        _ => continue,
                    };
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.f64_buf);
                        *valid = out_valid;
                    }
                }
                VmOp::NegF64 { src, dst } => {
                    let s_valid = match &regs[src as usize] {
                        RegSlot::F64 { data, valid } => {
                            for (dst_v, &src_v) in scratch.f64_buf.iter_mut().zip(data.iter()).take(len) {
                                *dst_v = -src_v;
                            }
                            *valid
                        }
                        _ => continue,
                    };
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.f64_buf);
                        *valid = s_valid;
                    }
                }
                VmOp::AbsF64 { src, dst } => {
                    let s_valid = match &regs[src as usize] {
                        RegSlot::F64 { data, valid } => {
                            for (dst_v, &src_v) in scratch.f64_buf.iter_mut().zip(data.iter()).take(len) {
                                *dst_v = src_v.abs();
                            }
                            *valid
                        }
                        _ => continue,
                    };
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.f64_buf);
                        *valid = s_valid;
                    }
                }
                VmOp::RoundF64 { src, digits, dst } => {
                    let d = digits.clamp(0, 10);
                    let scale = 10f64.powi(d);
                    let s_valid = match &regs[src as usize] {
                        RegSlot::F64 { data, valid } => {
                            if d == 0 {
                                for (dst_v, &x) in scratch.f64_buf.iter_mut().zip(data.iter()).take(len) {
                                    *dst_v = if x.is_finite() { x.round() } else { x };
                                }
                            } else {
                                for (dst_v, &x) in scratch.f64_buf.iter_mut().zip(data.iter()).take(len) {
                                    *dst_v = if x.is_finite() {
                                        (x * scale).round() / scale
                                    } else {
                                        x
                                    };
                                }
                            }
                            *valid
                        }
                        _ => continue,
                    };
                    if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.f64_buf);
                        *valid = s_valid;
                    }
                }
                VmOp::AddI64 { lhs, rhs, dst }
                | VmOp::SubI64 { lhs, rhs, dst }
                | VmOp::MulI64 { lhs, rhs, dst }
                | VmOp::DivI64 { lhs, rhs, dst }
                | VmOp::ModI64 { lhs, rhs, dst } => {
                    let out_valid = match (&regs[lhs as usize], &regs[rhs as usize]) {
                        (
                            RegSlot::I64 {
                                data: l_data,
                                valid: l_valid,
                            },
                            RegSlot::I64 {
                                data: r_data,
                                valid: r_valid,
                            },
                        ) => {
                            let mut v = [0u64; VM_BITMAP_WORDS];
                            for w in 0..words {
                                v[w] = l_valid[w] & r_valid[w] & all_mask[w];
                            }
                            match op {
                                VmOp::AddI64 { .. } => {
                                    for i in 0..len {
                                        scratch.i64_buf[i] = l_data[i].wrapping_add(r_data[i]);
                                    }
                                }
                                VmOp::SubI64 { .. } => {
                                    for i in 0..len {
                                        scratch.i64_buf[i] = l_data[i].wrapping_sub(r_data[i]);
                                    }
                                }
                                VmOp::MulI64 { .. } => {
                                    for i in 0..len {
                                        scratch.i64_buf[i] = l_data[i].wrapping_mul(r_data[i]);
                                    }
                                }
                                VmOp::DivI64 { .. } => {
                                    for i in 0..len {
                                        if !is_valid_bit(&v, i) {
                                            scratch.i64_buf[i] = 0;
                                            continue;
                                        }
                                        match l_data[i].checked_div(r_data[i]) {
                                            Some(q) => scratch.i64_buf[i] = q,
                                            None => {
                                                // Handles div-by-0 and i64::MIN / -1 safely!
                                                scratch.i64_buf[i] = 0;
                                                clear_bit(&mut v, i);
                                            }
                                        }
                                    }
                                }
                                VmOp::ModI64 { .. } => {
                                    for i in 0..len {
                                        if !is_valid_bit(&v, i) {
                                            scratch.i64_buf[i] = 0;
                                            continue;
                                        }
                                        match l_data[i].checked_rem(r_data[i]) {
                                            Some(rem) => scratch.i64_buf[i] = rem,
                                            None => {
                                                // Handles mod-by-0 and i64::MIN % -1 safely!
                                                scratch.i64_buf[i] = 0;
                                                clear_bit(&mut v, i);
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                            v
                        }
                        _ => continue,
                    };
                    if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.i64_buf);
                        *valid = out_valid;
                    }
                }
                VmOp::NegI64 { src, dst } => {
                    let s_valid = match &regs[src as usize] {
                        RegSlot::I64 { data, valid } => {
                            for (dst_v, &src_v) in scratch.i64_buf.iter_mut().zip(data.iter()).take(len) {
                                *dst_v = src_v.wrapping_neg();
                            }
                            *valid
                        }
                        _ => continue,
                    };
                    if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.i64_buf);
                        *valid = s_valid;
                    }
                }
                VmOp::AbsI64 { src, dst } => {
                    let s_valid = match &regs[src as usize] {
                        RegSlot::I64 { data, valid } => {
                            for (dst_v, &src_v) in scratch.i64_buf.iter_mut().zip(data.iter()).take(len) {
                                *dst_v = src_v.saturating_abs();
                            }
                            *valid
                        }
                        _ => continue,
                    };
                    if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                        std::mem::swap(data, &mut scratch.i64_buf);
                        *valid = s_valid;
                    }
                }
                VmOp::CmpF64 { op, lhs, rhs, dst } => {
                    let (out_bits, out_valid) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                        (
                            RegSlot::F64 {
                                data: l_data,
                                valid: l_valid,
                            },
                            RegSlot::F64 {
                                data: r_data,
                                valid: r_valid,
                            },
                        ) => {
                            let mut b = [0u64; VM_BITMAP_WORDS];
                            let mut v = [0u64; VM_BITMAP_WORDS];
                            for w in 0..words {
                                v[w] = l_valid[w] & r_valid[w] & all_mask[w];
                            }
                            for i in 0..len {
                                if is_valid_bit(&v, i) && cmp_f64(op, l_data[i], r_data[i]) {
                                    set_bit(&mut b, i);
                                }
                            }
                            (b, v)
                        }
                        _ => continue,
                    };
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        *bits = out_bits;
                        *valid = out_valid;
                    }
                }
                VmOp::CmpI64 { op, lhs, rhs, dst } => {
                    let (out_bits, out_valid) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                        (
                            RegSlot::I64 {
                                data: l_data,
                                valid: l_valid,
                            },
                            RegSlot::I64 {
                                data: r_data,
                                valid: r_valid,
                            },
                        ) => {
                            let mut b = [0u64; VM_BITMAP_WORDS];
                            let mut v = [0u64; VM_BITMAP_WORDS];
                            for w in 0..words {
                                v[w] = l_valid[w] & r_valid[w] & all_mask[w];
                            }
                            for i in 0..len {
                                if is_valid_bit(&v, i) && cmp_i64(op, l_data[i], r_data[i]) {
                                    set_bit(&mut b, i);
                                }
                            }
                            (b, v)
                        }
                        _ => continue,
                    };
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        *bits = out_bits;
                        *valid = out_valid;
                    }
                }
                VmOp::CmpBool { op, lhs, rhs, dst } => {
                    let (l_bits, l_valid) = match &regs[lhs as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    let (r_bits, r_valid) = match &regs[rhs as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        *bits = [0u64; VM_BITMAP_WORDS];
                        for w in 0..words {
                            valid[w] = l_valid[w] & r_valid[w] & all_mask[w];
                        }
                        valid[words..VM_BITMAP_WORDS].fill(0);
                        for i in 0..len {
                            if is_valid_bit(valid, i)
                                && cmp_bool(op, is_valid_bit(&l_bits, i), is_valid_bit(&r_bits, i))
                            {
                                set_bit(bits, i);
                            }
                        }
                    }
                }
                VmOp::And3vl { lhs, rhs, dst } => {
                    let (lb, lv) = match &regs[lhs as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    let (rb, rv) = match &regs[rhs as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        // Bit-parallel SQL 3VL AND (64 rows / word):
                        // TRUE iff both TRUE; FALSE iff either FALSE; else UNKNOWN.
                        for w in 0..words {
                            let m = all_mask[w];
                            let tl = lb[w] & lv[w];
                            let fl = (!lb[w]) & lv[w];
                            let tr = rb[w] & rv[w];
                            let fr = (!rb[w]) & rv[w];
                            let res_t = tl & tr;
                            let res_f = fl | fr;
                            bits[w] = res_t & m;
                            valid[w] = (res_t | res_f) & m;
                        }
                        for w in words..VM_BITMAP_WORDS {
                            bits[w] = 0;
                            valid[w] = 0;
                        }
                    }
                }
                VmOp::Or3vl { lhs, rhs, dst } => {
                    let (lb, lv) = match &regs[lhs as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    let (rb, rv) = match &regs[rhs as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        // Bit-parallel SQL 3VL OR (64 rows / word):
                        // TRUE iff either TRUE; FALSE iff both FALSE; else UNKNOWN.
                        for w in 0..words {
                            let m = all_mask[w];
                            let tl = lb[w] & lv[w];
                            let fl = (!lb[w]) & lv[w];
                            let tr = rb[w] & rv[w];
                            let fr = (!rb[w]) & rv[w];
                            let res_t = tl | tr;
                            let res_f = fl & fr;
                            bits[w] = res_t & m;
                            valid[w] = (res_t | res_f) & m;
                        }
                        for w in words..VM_BITMAP_WORDS {
                            bits[w] = 0;
                            valid[w] = 0;
                        }
                    }
                }
                VmOp::Not3vl { src, dst } => {
                    let (sb, sv) = match &regs[src as usize] {
                        RegSlot::Bool { bits, valid } => (*bits, *valid),
                        _ => continue,
                    };
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        for w in 0..words {
                            let m = all_mask[w];
                            valid[w] = sv[w] & m;
                            bits[w] = (!sb[w]) & sv[w] & m;
                        }
                        for w in words..VM_BITMAP_WORDS {
                            bits[w] = 0;
                            valid[w] = 0;
                        }
                    }
                }
                VmOp::IsNull { src, dst } => {
                    let sv = *regs[src as usize].valid_words();
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        for w in 0..words {
                            let m = all_mask[w];
                            valid[w] = m;
                            bits[w] = (!sv[w]) & m;
                        }
                        for w in words..VM_BITMAP_WORDS {
                            bits[w] = 0;
                            valid[w] = 0;
                        }
                    }
                }
                VmOp::IsNotNull { src, dst } => {
                    let sv = *regs[src as usize].valid_words();
                    if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                        for w in 0..words {
                            let m = all_mask[w];
                            valid[w] = m;
                            bits[w] = sv[w] & m;
                        }
                        for w in words..VM_BITMAP_WORDS {
                            bits[w] = 0;
                            valid[w] = 0;
                        }
                    }
                }
                VmOp::Coalesce { lhs, rhs, dst } => match self.reg_types[dst as usize] {
                    VmType::F64 => {
                        let out_valid = match (&regs[lhs as usize], &regs[rhs as usize]) {
                            (
                                RegSlot::F64 {
                                    data: l_data,
                                    valid: l_valid,
                                },
                                RegSlot::F64 {
                                    data: r_data,
                                    valid: r_valid,
                                },
                            ) => {
                                let mut v = [0u64; VM_BITMAP_WORDS];
                                for w in 0..words {
                                    v[w] = (l_valid[w] | r_valid[w]) & all_mask[w];
                                }
                                for i in 0..len {
                                    scratch.f64_buf[i] = if is_valid_bit(l_valid, i) {
                                        l_data[i]
                                    } else {
                                        r_data[i]
                                    };
                                }
                                v
                            }
                            _ => continue,
                        };
                        if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                            std::mem::swap(data, &mut scratch.f64_buf);
                            *valid = out_valid;
                        }
                    }
                    VmType::I64 => {
                        let out_valid = match (&regs[lhs as usize], &regs[rhs as usize]) {
                            (
                                RegSlot::I64 {
                                    data: l_data,
                                    valid: l_valid,
                                },
                                RegSlot::I64 {
                                    data: r_data,
                                    valid: r_valid,
                                },
                            ) => {
                                let mut v = [0u64; VM_BITMAP_WORDS];
                                for w in 0..words {
                                    v[w] = (l_valid[w] | r_valid[w]) & all_mask[w];
                                }
                                for i in 0..len {
                                    scratch.i64_buf[i] = if is_valid_bit(l_valid, i) {
                                        l_data[i]
                                    } else {
                                        r_data[i]
                                    };
                                }
                                v
                            }
                            _ => continue,
                        };
                        if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                            std::mem::swap(data, &mut scratch.i64_buf);
                            *valid = out_valid;
                        }
                    }
                    VmType::Bool => {
                        let (lb, lv) = match &regs[lhs as usize] {
                            RegSlot::Bool { bits, valid } => (*bits, *valid),
                            _ => continue,
                        };
                        let (rb, rv) = match &regs[rhs as usize] {
                            RegSlot::Bool { bits, valid } => (*bits, *valid),
                            _ => continue,
                        };
                        if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                            for w in 0..words {
                                let m = all_mask[w];
                                valid[w] = (lv[w] | rv[w]) & m;
                                bits[w] = ((lb[w] & lv[w]) | (rb[w] & rv[w] & !lv[w])) & m;
                            }
                            for w in words..VM_BITMAP_WORDS {
                                bits[w] = 0;
                                valid[w] = 0;
                            }
                        }
                    }
                },
                VmOp::CaseWhen {
                    cond,
                    then_reg,
                    else_reg,
                    dst,
                } => {
                    // Condition selects THEN strictly when TRUE (`cond.bits & cond.valid`);
                    // both FALSE and UNKNOWN/NULL fall through to ELSE.
                    let mut cond_true = [0u64; VM_BITMAP_WORDS];
                    if let RegSlot::Bool { bits, valid } = &regs[cond as usize] {
                        for w in 0..words {
                            cond_true[w] = bits[w] & valid[w] & all_mask[w];
                        }
                    } else {
                        continue;
                    }
                    match self.reg_types[dst as usize] {
                        VmType::F64 => {
                            let out_valid =
                                match (&regs[then_reg as usize], &regs[else_reg as usize]) {
                                    (
                                        RegSlot::F64 {
                                            data: t_data,
                                            valid: t_valid,
                                        },
                                        RegSlot::F64 {
                                            data: e_data,
                                            valid: e_valid,
                                        },
                                    ) => {
                                        let mut v = [0u64; VM_BITMAP_WORDS];
                                        for w in 0..words {
                                            let c = cond_true[w];
                                            v[w] = ((c & t_valid[w]) | ((!c) & e_valid[w]))
                                                & all_mask[w];
                                        }
                                        for i in 0..len {
                                            scratch.f64_buf[i] = if is_valid_bit(&cond_true, i) {
                                                t_data[i]
                                            } else {
                                                e_data[i]
                                            };
                                        }
                                        v
                                    }
                                    _ => continue,
                                };
                            if let RegSlot::F64 { data, valid } = &mut regs[dst as usize] {
                                std::mem::swap(data, &mut scratch.f64_buf);
                                *valid = out_valid;
                            }
                        }
                        VmType::I64 => {
                            let out_valid =
                                match (&regs[then_reg as usize], &regs[else_reg as usize]) {
                                    (
                                        RegSlot::I64 {
                                            data: t_data,
                                            valid: t_valid,
                                        },
                                        RegSlot::I64 {
                                            data: e_data,
                                            valid: e_valid,
                                        },
                                    ) => {
                                        let mut v = [0u64; VM_BITMAP_WORDS];
                                        for w in 0..words {
                                            let c = cond_true[w];
                                            v[w] = ((c & t_valid[w]) | ((!c) & e_valid[w]))
                                                & all_mask[w];
                                        }
                                        for i in 0..len {
                                            scratch.i64_buf[i] = if is_valid_bit(&cond_true, i) {
                                                t_data[i]
                                            } else {
                                                e_data[i]
                                            };
                                        }
                                        v
                                    }
                                    _ => continue,
                                };
                            if let RegSlot::I64 { data, valid } = &mut regs[dst as usize] {
                                std::mem::swap(data, &mut scratch.i64_buf);
                                *valid = out_valid;
                            }
                        }
                        VmType::Bool => {
                            let (tb, tv) = match &regs[then_reg as usize] {
                                RegSlot::Bool { bits, valid } => (*bits, *valid),
                                _ => continue,
                            };
                            let (eb, ev) = match &regs[else_reg as usize] {
                                RegSlot::Bool { bits, valid } => (*bits, *valid),
                                _ => continue,
                            };
                            if let RegSlot::Bool { bits, valid } = &mut regs[dst as usize] {
                                for w in 0..words {
                                    let c = cond_true[w];
                                    let m = all_mask[w];
                                    valid[w] = ((c & tv[w]) | ((!c) & ev[w])) & m;
                                    bits[w] = ((c & tb[w] & tv[w]) | ((!c) & eb[w] & ev[w])) & m;
                                }
                                for w in words..VM_BITMAP_WORDS {
                                    bits[w] = 0;
                                    valid[w] = 0;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn alloc_reg_slots(&self, tile_cap: usize) -> Vec<RegSlot> {
        self.reg_types
            .iter()
            .map(|&ty| RegSlot::new(ty, tile_cap))
            .collect()
    }

    /// Evaluate a predicate program and return a 64-row packed selection bitmask where
    /// ONLY strictly `TRUE` rows pass (`FALSE` and SQL 3VL `UNKNOWN/NULL` are excluded!).
    ///
    /// If `batch.selection` is present, the returned bitmask is intersected with it.
    pub fn eval_filter(&self, batch: &VmColumnBatch) -> Vec<u64> {
        let total = batch.row_count;
        if total == 0 {
            return Vec::new();
        }
        let total_words = total.div_ceil(64);
        let mut out = vec![0u64; total_words];
        let tile_cap = total.min(VM_BATCH_SIZE);
        let mut regs = self.alloc_reg_slots(tile_cap);
        let mut scratch = EvalScratch::new(tile_cap);

        let mut offset = 0usize;
        while offset < total {
            let len = (total - offset).min(VM_BATCH_SIZE);
            let words = len.div_ceil(64);
            let word_offset = offset / 64;
            let all_mask = tile_valid_mask(len);

            self.execute_tile(batch, offset, len, &mut regs, &mut scratch);

            match &regs[self.result_reg as usize] {
                RegSlot::Bool { bits, valid } => {
                    for w in 0..words {
                        let sel = batch
                            .selection
                            .as_ref()
                            .map_or(u64::MAX, |s| s.get(word_offset + w).copied().unwrap_or(0));
                        out[word_offset + w] = bits[w] & valid[w] & all_mask[w] & sel;
                    }
                }
                RegSlot::I64 { data, valid } => {
                    for i in 0..len {
                        if is_valid_bit(valid, i) && data[i] != 0 {
                            out[word_offset + (i >> 6)] |= 1u64 << (i & 63);
                        }
                    }
                    if let Some(sel) = &batch.selection {
                        for w in 0..words {
                            out[word_offset + w] &= sel.get(word_offset + w).copied().unwrap_or(0);
                        }
                    }
                }
                RegSlot::F64 { data, valid } => {
                    for i in 0..len {
                        if is_valid_bit(valid, i) && data[i] != 0.0 && !data[i].is_nan() {
                            out[word_offset + (i >> 6)] |= 1u64 << (i & 63);
                        }
                    }
                    if let Some(sel) = &batch.selection {
                        for w in 0..words {
                            out[word_offset + w] &= sel.get(word_offset + w).copied().unwrap_or(0);
                        }
                    }
                }
            }
            offset += len;
        }
        out
    }

    /// Evaluate a boolean expression and return `(true_bits, valid_bits)` 3VL packed bitmaps.
    pub fn eval_bool(&self, batch: &VmColumnBatch) -> (Vec<u64>, Vec<u64>) {
        let total = batch.row_count;
        if total == 0 {
            return (Vec::new(), Vec::new());
        }
        let total_words = total.div_ceil(64);
        let mut out_bits = vec![0u64; total_words];
        let mut out_valid = vec![0u64; total_words];
        let tile_cap = total.min(VM_BATCH_SIZE);
        let mut regs = self.alloc_reg_slots(tile_cap);
        let mut scratch = EvalScratch::new(tile_cap);

        let mut offset = 0usize;
        while offset < total {
            let len = (total - offset).min(VM_BATCH_SIZE);
            let words = len.div_ceil(64);
            let word_offset = offset / 64;
            let all_mask = tile_valid_mask(len);

            self.execute_tile(batch, offset, len, &mut regs, &mut scratch);

            match &regs[self.result_reg as usize] {
                RegSlot::Bool { bits, valid } => {
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                        out_bits[word_offset + w] = bits[w] & valid[w] & all_mask[w];
                    }
                }
                RegSlot::I64 { data, valid } => {
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                    for i in 0..len {
                        if is_valid_bit(valid, i) && data[i] != 0 {
                            out_bits[word_offset + (i >> 6)] |= 1u64 << (i & 63);
                        }
                    }
                }
                RegSlot::F64 { data, valid } => {
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                    for i in 0..len {
                        if is_valid_bit(valid, i) && data[i] != 0.0 && !data[i].is_nan() {
                            out_bits[word_offset + (i >> 6)] |= 1u64 << (i & 63);
                        }
                    }
                }
            }
            offset += len;
        }
        (out_bits, out_valid)
    }

    /// Evaluate a numeric expression as `f64`, returning `(values, validity_bitmap)`.
    pub fn eval_f64(&self, batch: &VmColumnBatch) -> (Vec<f64>, Vec<u64>) {
        let total = batch.row_count;
        if total == 0 {
            return (Vec::new(), Vec::new());
        }
        let total_words = total.div_ceil(64);
        let mut out_vals = Vec::with_capacity(total);
        let mut out_valid = vec![0u64; total_words];
        let tile_cap = total.min(VM_BATCH_SIZE);
        let mut regs = self.alloc_reg_slots(tile_cap);
        let mut scratch = EvalScratch::new(tile_cap);

        let mut offset = 0usize;
        while offset < total {
            let len = (total - offset).min(VM_BATCH_SIZE);
            let words = len.div_ceil(64);
            let word_offset = offset / 64;
            let all_mask = tile_valid_mask(len);

            self.execute_tile(batch, offset, len, &mut regs, &mut scratch);

            match &regs[self.result_reg as usize] {
                RegSlot::F64 { data, valid } => {
                    out_vals.extend_from_slice(&data[..len]);
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                }
                RegSlot::I64 { data, valid } => {
                    for &v in &data[..len] {
                        out_vals.push(v as f64);
                    }
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                }
                RegSlot::Bool { bits, valid } => {
                    for i in 0..len {
                        out_vals.push(if is_valid_bit(bits, i) { 1.0 } else { 0.0 });
                    }
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                }
            }
            offset += len;
        }
        (out_vals, out_valid)
    }

    /// Evaluate a numeric expression as `i64`, returning `(values, validity_bitmap)`.
    pub fn eval_i64(&self, batch: &VmColumnBatch) -> (Vec<i64>, Vec<u64>) {
        let total = batch.row_count;
        if total == 0 {
            return (Vec::new(), Vec::new());
        }
        let total_words = total.div_ceil(64);
        let mut out_vals = Vec::with_capacity(total);
        let mut out_valid = vec![0u64; total_words];
        let tile_cap = total.min(VM_BATCH_SIZE);
        let mut regs = self.alloc_reg_slots(tile_cap);
        let mut scratch = EvalScratch::new(tile_cap);

        let mut offset = 0usize;
        while offset < total {
            let len = (total - offset).min(VM_BATCH_SIZE);
            let words = len.div_ceil(64);
            let word_offset = offset / 64;
            let all_mask = tile_valid_mask(len);

            self.execute_tile(batch, offset, len, &mut regs, &mut scratch);

            match &regs[self.result_reg as usize] {
                RegSlot::I64 { data, valid } => {
                    out_vals.extend_from_slice(&data[..len]);
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                }
                RegSlot::F64 { data, valid } => {
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                    for (i, &x) in data[..len].iter().enumerate() {
                        if is_valid_bit(valid, i) && x.is_finite() {
                            out_vals.push(x as i64);
                        } else {
                            out_vals.push(0);
                            out_valid[word_offset + (i >> 6)] &= !(1u64 << (i & 63));
                        }
                    }
                }
                RegSlot::Bool { bits, valid } => {
                    for i in 0..len {
                        out_vals.push(if is_valid_bit(bits, i) { 1 } else { 0 });
                    }
                    for w in 0..words {
                        out_valid[word_offset + w] = valid[w] & all_mask[w];
                    }
                }
            }
            offset += len;
        }
        (out_vals, out_valid)
    }
}

// ── Unit Tests ───────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn bit_at(bitmap: &[u64], i: usize) -> bool {
        ((bitmap[i >> 6] >> (i & 63)) & 1) != 0
    }

    fn make_bitmap(flags: &[bool]) -> Vec<u64> {
        let mut out = vec![0u64; flags.len().div_ceil(64)];
        for (i, &f) in flags.iter().enumerate() {
            if f {
                out[i >> 6] |= 1u64 << (i & 63);
            }
        }
        out
    }

    #[test]
    fn sql_3vl_truth_tables_exact() {
        // All 9 pairs of (TRUE, FALSE, UNKNOWN) x (TRUE, FALSE, UNKNOWN)
        let states: [Option<bool>; 3] = [Some(true), Some(false), None];
        let mut a_vals = Vec::new();
        let mut a_valid = Vec::new();
        let mut b_vals = Vec::new();
        let mut b_valid = Vec::new();
        for &sa in &states {
            for &sb in &states {
                a_vals.push(u8::from(sa == Some(true)));
                a_valid.push(sa.is_some());
                b_vals.push(u8::from(sb == Some(true)));
                b_valid.push(sb.is_some());
            }
        }

        let mut batch = VmColumnBatch::new(9);
        batch.add_bool_col("a", a_vals, Some(make_bitmap(&a_valid)));
        batch.add_bool_col("b", b_vals, Some(make_bitmap(&b_valid)));
        let schema = vec![("a".into(), VmType::Bool), ("b".into(), VmType::Bool)];

        // AND truth table
        let and_expr = Expr::Binary {
            left: Box::new(Expr::Column("a".into())),
            op: BinOp::And,
            right: Box::new(Expr::Column("b".into())),
        };
        let and_prog = compile_expr(&and_expr, &schema).expect("compile AND");
        let (and_bits, and_valid) = and_prog.eval_bool(&batch);
        let and_filter = and_prog.eval_filter(&batch);

        // OR truth table
        let or_expr = Expr::Binary {
            left: Box::new(Expr::Column("a".into())),
            op: BinOp::Or,
            right: Box::new(Expr::Column("b".into())),
        };
        let or_prog = compile_expr(&or_expr, &schema).expect("compile OR");
        let (or_bits, or_valid) = or_prog.eval_bool(&batch);
        let or_filter = or_prog.eval_filter(&batch);

        // NOT truth table
        let not_expr = Expr::Not(Box::new(Expr::Column("a".into())));
        let not_prog = compile_expr(&not_expr, &schema).expect("compile NOT");
        let (not_bits, not_valid) = not_prog.eval_bool(&batch);

        let mut row = 0usize;
        for &sa in &states {
            for &sb in &states {
                let exp_and = match (sa, sb) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                };
                let got_and = if bit_at(&and_valid, row) {
                    Some(bit_at(&and_bits, row))
                } else {
                    None
                };
                assert_eq!(got_and, exp_and, "AND mismatch for ({sa:?}, {sb:?})");
                assert_eq!(bit_at(&and_filter, row), exp_and == Some(true));

                let exp_or = match (sa, sb) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                };
                let got_or = if bit_at(&or_valid, row) {
                    Some(bit_at(&or_bits, row))
                } else {
                    None
                };
                assert_eq!(got_or, exp_or, "OR mismatch for ({sa:?}, {sb:?})");
                assert_eq!(bit_at(&or_filter, row), exp_or == Some(true));

                let exp_not = sa.map(|x| !x);
                let got_not = if bit_at(&not_valid, row) {
                    Some(bit_at(&not_bits, row))
                } else {
                    None
                };
                assert_eq!(got_not, exp_not, "NOT mismatch for {sa:?}");

                row += 1;
            }
        }
    }

    #[test]
    fn ieee754_nan_and_div_by_zero_and_i64_min_overflow_safety() {
        let mut batch = VmColumnBatch::new(6);
        batch.add_f64_col(
            "x",
            vec![10.0, 10.0, f64::NAN, f64::NAN, 10.0, 5.0],
            None,
        );
        batch.add_f64_col(
            "y",
            vec![2.0, 0.0, 1.0, f64::NAN, -0.0, 2.0],
            None,
        );
        batch.add_i64_col(
            "a",
            vec![100, 100, i64::MIN, i64::MIN, 7, -9],
            None,
        );
        batch.add_i64_col(
            "b",
            vec![5, 0, -1, 2, 0, 4],
            None,
        );
        let schema = vec![
            ("x".into(), VmType::F64),
            ("y".into(), VmType::F64),
            ("a".into(), VmType::I64),
            ("b".into(), VmType::I64),
        ];

        // Float div-by-zero (+0.0 and -0.0) and non-finite (Inf/NaN) results -> NULL (matching eval_arithmetic)
        let div_f = Expr::Binary {
            left: Box::new(Expr::Column("x".into())),
            op: BinOp::Div,
            right: Box::new(Expr::Column("y".into())),
        };
        let prog_div_f = compile_expr(&div_f, &schema).unwrap();
        let (vals, valid) = prog_div_f.eval_f64(&batch);
        assert!(bit_at(&valid, 0) && (vals[0] - 5.0).abs() < 1e-12);
        assert!(!bit_at(&valid, 1), "10.0 / 0.0 must be NULL");
        assert!(!bit_at(&valid, 2), "NaN / 1.0 must be NULL (non-finite)");
        assert!(!bit_at(&valid, 3), "NaN / NaN must be NULL (non-finite)");
        assert!(!bit_at(&valid, 4), "10.0 / -0.0 must be NULL");
        assert!(bit_at(&valid, 5) && (vals[5] - 2.5).abs() < 1e-12);

        // IEEE-754 NaN comparisons: NaN == NaN is false, NaN != NaN is true, NaN < 1.0 is false
        let eq_f = Expr::Binary {
            left: Box::new(Expr::Column("x".into())),
            op: BinOp::Eq,
            right: Box::new(Expr::Column("y".into())),
        };
        let neq_f = Expr::Binary {
            left: Box::new(Expr::Column("x".into())),
            op: BinOp::Neq,
            right: Box::new(Expr::Column("y".into())),
        };
        let eq_mask = compile_expr(&eq_f, &schema).unwrap().eval_filter(&batch);
        let neq_mask = compile_expr(&neq_f, &schema).unwrap().eval_filter(&batch);
        assert!(!bit_at(&eq_mask, 3), "NaN == NaN must be false");
        assert!(bit_at(&neq_mask, 3), "NaN != NaN must be true");
        assert!(bit_at(&neq_mask, 2), "NaN != 1.0 must be true");

        // Integer column division evaluates in F64 (matching eval_arithmetic: -9 / 4 == -2.25, / 0 -> NULL)
        let div_i = Expr::Binary {
            left: Box::new(Expr::Column("a".into())),
            op: BinOp::Div,
            right: Box::new(Expr::Column("b".into())),
        };
        let prog_div_i = compile_expr(&div_i, &schema).unwrap();
        assert_eq!(prog_div_i.result_type, VmType::F64);
        let (fvals, fvalid) = prog_div_i.eval_f64(&batch);
        assert!(bit_at(&fvalid, 0) && (fvals[0] - 20.0).abs() < 1e-12);
        assert!(!bit_at(&fvalid, 1), "100 / 0 must be NULL");
        assert!(bit_at(&fvalid, 2) && (fvals[2] - (-(i64::MIN as f64))).abs() < 1e6);
        assert!(bit_at(&fvalid, 3) && (fvals[3] - ((i64::MIN as f64) / 2.0)).abs() < 1e6);
        assert!(!bit_at(&fvalid, 4), "7 / 0 must be NULL");
        assert!(bit_at(&fvalid, 5) && (fvals[5] - (-2.25)).abs() < 1e-12);

        // Integer mod-by-zero AND i64::MIN % -1 -> NULL, zero panics!
        let mod_i = Expr::Binary {
            left: Box::new(Expr::Column("a".into())),
            op: BinOp::Mod,
            right: Box::new(Expr::Column("b".into())),
        };
        let (mvals, mvalid) = compile_expr(&mod_i, &schema).unwrap().eval_i64(&batch);
        assert!(bit_at(&mvalid, 0) && mvals[0] == 0);
        assert!(!bit_at(&mvalid, 1));
        assert!(!bit_at(&mvalid, 2));
        assert!(bit_at(&mvalid, 5) && mvals[5] == -1);
    }

    #[test]
    fn i64_add_sub_mul_neg_wrap_like_row_path() {
        let mut batch = VmColumnBatch::new(2);
        batch.add_i64_col("x", vec![i64::MAX, i64::MIN], None);
        batch.add_i64_col("y", vec![1, 1], None);
        batch.add_i64_col("two", vec![2, 2], None);
        let schema = vec![
            ("x".into(), VmType::I64),
            ("y".into(), VmType::I64),
            ("two".into(), VmType::I64),
        ];
        let bin = |op: BinOp, rhs: &str| Expr::Binary {
            left: Box::new(Expr::Column("x".into())),
            op,
            right: Box::new(Expr::Column(rhs.into())),
        };
        for (label, expr, expected) in [
            ("x + y", bin(BinOp::Add, "y"), [i64::MIN, i64::MIN + 1]),
            ("x - y", bin(BinOp::Sub, "y"), [i64::MAX - 1, i64::MAX]),
            ("x * two", bin(BinOp::Mul, "two"), [-2, 0]),
            (
                "-x",
                Expr::UnaryNeg(Box::new(Expr::Column("x".into()))),
                [i64::MIN + 1, i64::MIN],
            ),
        ] {
            let prog = compile_expr(&expr, &schema).expect(label);
            assert_eq!(prog.result_type, VmType::I64, "{label}");
            let (vals, valid) = prog.eval_i64(&batch);
            assert!(bit_at(&valid, 0) && bit_at(&valid, 1), "{label}");
            assert_eq!(vals, expected, "{label}");
        }
    }

    #[test]
    fn compound_arithmetic_case_coalesce_parity_across_5000_rows() {
        // Test tiling across 5,000 rows (> 4 full 1,024-row L1 batches + partial tail!)
        // Expression:
        //   CASE
        //     WHEN COALESCE(cost, 0.0) > 10.0 AND tokens IS NOT NULL
        //       THEN ROUND(ABS(cost * 1.5 - tokens / 100.0), 2)
        //     WHEN cost IS NULL
        //       THEN -1.0
        //     ELSE COALESCE(cost / denom, 99.0)
        //   END
        let n = 5_000usize;
        let mut cost = Vec::with_capacity(n);
        let mut cost_v = Vec::with_capacity(n);
        let mut tokens = Vec::with_capacity(n);
        let mut tokens_v = Vec::with_capacity(n);
        let mut denom = Vec::with_capacity(n);
        let mut denom_v = Vec::with_capacity(n);

        for i in 0..n {
            cost.push(((i % 37) as f64) * 0.7 - 2.0);
            cost_v.push(i % 11 != 0);
            tokens.push((i as i64 % 500) * 3 - 50);
            tokens_v.push(i % 13 != 0);
            denom.push(if i % 7 == 0 { 0.0 } else { ((i % 9) as f64) + 1.0 });
            denom_v.push(i % 17 != 0);
        }

        let mut batch = VmColumnBatch::new(n);
        batch.add_f64_col("cost", cost.clone(), Some(make_bitmap(&cost_v)));
        batch.add_i64_col("tokens", tokens.clone(), Some(make_bitmap(&tokens_v)));
        batch.add_f64_col("denom", denom.clone(), Some(make_bitmap(&denom_v)));

        let schema = vec![
            ("cost".into(), VmType::F64),
            ("tokens".into(), VmType::I64),
            ("denom".into(), VmType::F64),
        ];

        let expr = Expr::Case {
            operand: None,
            branches: vec![
                (
                    Expr::Binary {
                        left: Box::new(Expr::Binary {
                            left: Box::new(Expr::Function {
                                name: "COALESCE".into(),
                                args: vec![
                                    Expr::Column("cost".into()),
                                    Expr::Literal(Literal::Float(0.0)),
                                ],
                            }),
                            op: BinOp::Gt,
                            right: Box::new(Expr::Literal(Literal::Float(10.0))),
                        }),
                        op: BinOp::And,
                        right: Box::new(Expr::IsNull {
                            expr: Box::new(Expr::Column("tokens".into())),
                            negated: true,
                        }),
                    },
                    Expr::Function {
                        name: "ROUND".into(),
                        args: vec![
                            Expr::Function {
                                name: "ABS".into(),
                                args: vec![Expr::Binary {
                                    left: Box::new(Expr::Binary {
                                        left: Box::new(Expr::Column("cost".into())),
                                        op: BinOp::Mul,
                                        right: Box::new(Expr::Literal(Literal::Float(1.5))),
                                    }),
                                    op: BinOp::Sub,
                                    right: Box::new(Expr::Binary {
                                        left: Box::new(Expr::Column("tokens".into())),
                                        op: BinOp::Div,
                                        right: Box::new(Expr::Literal(Literal::Float(100.0))),
                                    }),
                                }],
                            },
                            Expr::Literal(Literal::Int(2)),
                        ],
                    },
                ),
                (
                    Expr::IsNull {
                        expr: Box::new(Expr::Column("cost".into())),
                        negated: false,
                    },
                    Expr::UnaryNeg(Box::new(Expr::Literal(Literal::Float(1.0)))),
                ),
            ],
            else_expr: Some(Box::new(Expr::Function {
                name: "COALESCE".into(),
                args: vec![
                    Expr::Binary {
                        left: Box::new(Expr::Column("cost".into())),
                        op: BinOp::Div,
                        right: Box::new(Expr::Column("denom".into())),
                    },
                    Expr::Literal(Literal::Float(99.0)),
                ],
            })),
        };

        let prog = compile_expr(&expr, &schema).expect("compile compound CASE/COALESCE");
        assert_eq!(prog.result_type, VmType::F64);
        let (vm_vals, vm_valid) = prog.eval_f64(&batch);
        assert_eq!(vm_vals.len(), n);

        // Naive row-by-row oracle parity across all 5,000 rows!
        for i in 0..n {
            let c = if cost_v[i] { Some(cost[i]) } else { None };
            let t = if tokens_v[i] { Some(tokens[i]) } else { None };
            let d = if denom_v[i] { Some(denom[i]) } else { None };

            let expected = if let (Some(cv), Some(tv)) = (c, t)
                && cv > 10.0
            {
                let raw = (cv * 1.5 - (tv as f64) / 100.0).abs();
                Some((raw * 100.0).round() / 100.0)
            } else if c.is_none() {
                Some(-1.0)
            } else {
                let div = match (c, d) {
                    (Some(cv), Some(dv)) if dv != 0.0 => Some(cv / dv),
                    _ => None,
                };
                div.or(Some(99.0))
            };

            let got = if bit_at(&vm_valid, i) {
                Some(vm_vals[i])
            } else {
                None
            };
            match (got, expected) {
                (Some(g), Some(e)) => {
                    assert!(
                        (g - e).abs() < 1e-12,
                        "row {i}: VM={g} != oracle={e}"
                    );
                }
                (None, None) => {}
                _ => panic!("row {i}: validity mismatch VM={got:?} vs oracle={expected:?}"),
            }
        }
    }

    #[test]
    fn compiler_enforces_op_and_reg_caps_and_fallback() {
        let schema = vec![("x".into(), VmType::F64)];

        // Unsupported construct (Regex / UDF / string literal) returns None cleanly.
        let udf = Expr::Function {
            name: "CUSTOM_UDF".into(),
            args: vec![Expr::Column("x".into())],
        };
        assert!(compile_expr(&udf, &schema).is_none());

        let regex_expr = Expr::Binary {
            left: Box::new(Expr::Column("x".into())),
            op: BinOp::Regex,
            right: Box::new(Expr::Literal(Literal::Str("abc".into()))),
        };
        assert!(compile_expr(&regex_expr, &schema).is_none());

        // Pathological wide binary tree exceeding MAX_VM_REGS (256) returns None cleanly (no panic).
        fn wide_add(depth: usize) -> Expr {
            if depth == 0 {
                Expr::Column("x".into())
            } else {
                Expr::Binary {
                    left: Box::new(wide_add(depth - 1)),
                    op: BinOp::Add,
                    right: Box::new(wide_add(depth - 1)),
                }
            }
        }
        // Depth 9 -> 2^9 = 512 leaves -> > 1,000 regs > MAX_VM_REGS!
        let huge = wide_add(9);
        assert!(
            compile_expr(&huge, &schema).is_none(),
            "pathological AST exceeding MAX_VM_REGS must fail gracefully"
        );
    }

    #[test]
    fn active_selection_bitmask_respected_in_eval_filter() {
        let mut batch = VmColumnBatch::new(8).with_selection(vec![0b1010_0101u64]);
        batch.add_i64_col("v", vec![10, 20, 30, 40, 50, 60, 70, 80], None);
        let schema = vec![("v".into(), VmType::I64)];

        let expr = Expr::Binary {
            left: Box::new(Expr::Column("v".into())),
            op: BinOp::Ge,
            right: Box::new(Expr::Literal(Literal::Int(30))),
        };
        let mask = compile_expr(&expr, &schema).unwrap().eval_filter(&batch);
        // Rows >= 30 are indices 2,3,4,5,6,7 (0b1111_1100); intersected with 0b1010_0101 -> 0b1010_0100.
        assert_eq!(mask, vec![0b1010_0100u64]);
    }

    #[test]
    fn between_in_list_cast_and_deep_nesting_caps() {
        let mut batch = VmColumnBatch::new(5);
        batch.add_i64_col(
            "x",
            vec![5, 15, 0, 10, 1],
            Some(make_bitmap(&[true, true, false, true, true])),
        );
        batch.add_f64_col(
            "f",
            vec![3.7, f64::NAN, f64::INFINITY, -2.9, 0.0],
            None,
        );
        let schema = vec![("x".into(), VmType::I64), ("f".into(), VmType::F64)];

        // x BETWEEN 1 AND 10 -> rows 0 (5), 3 (10), 4 (1) pass; row 1 (15) false; row 2 (NULL) unknown.
        let between = Expr::Between {
            expr: Box::new(Expr::Column("x".into())),
            low: Box::new(Expr::Literal(Literal::Int(1))),
            high: Box::new(Expr::Literal(Literal::Int(10))),
            negated: false,
        };
        let mask = compile_expr(&between, &schema).unwrap().eval_filter(&batch);
        assert_eq!(mask, vec![0b11001u64]);

        // x NOT IN (1, NULL): row 4 (x=1) is FALSE; rows 0,1,3 are UNKNOWN (excluded from filter!); row 2 is UNKNOWN!
        let not_in_with_null = Expr::NotInList {
            expr: Box::new(Expr::Column("x".into())),
            list: vec![Literal::Int(1), Literal::Null],
        };
        let (nb, nv) = compile_expr(&not_in_with_null, &schema)
            .unwrap()
            .eval_bool(&batch);
        assert!(bit_at(&nv, 4) && !bit_at(&nb, 4), "1 NOT IN (1, NULL) must be FALSE");
        assert!(!bit_at(&nv, 0), "5 NOT IN (1, NULL) must be UNKNOWN");
        assert!(!bit_at(&nv, 2), "NULL NOT IN (1, NULL) must be UNKNOWN");

        // CAST(f AS BIGINT): NaN and +Inf must become NULL!
        let cast_expr = Expr::Cast {
            expr: Box::new(Expr::Column("f".into())),
            target_type: "BIGINT".into(),
        };
        let (cv, cvalid) = compile_expr(&cast_expr, &schema).unwrap().eval_i64(&batch);
        assert!(bit_at(&cvalid, 0) && cv[0] == 3);
        assert!(!bit_at(&cvalid, 1), "CAST(NaN AS BIGINT) must be NULL");
        assert!(!bit_at(&cvalid, 2), "CAST(+Inf AS BIGINT) must be NULL");
        assert!(bit_at(&cvalid, 3) && cv[3] == -2);

        // Deeply nested expression exceeding MAX_COMPILE_DEPTH (128) returns None without stack overflow.
        let mut deep = Expr::Column("x".into());
        for _ in 0..160 {
            deep = Expr::UnaryNeg(Box::new(deep));
        }
        assert!(compile_expr(&deep, &schema).is_none());

        // Empty batch returns empty vectors cleanly.
        let empty = VmColumnBatch::new(0);
        let prog = compile_expr(&cast_expr, &schema).unwrap();
        assert!(prog.eval_i64(&empty).0.is_empty());
        assert!(prog.eval_f64(&empty).0.is_empty());
        assert!(prog.eval_filter(&empty).is_empty());
    }
}
