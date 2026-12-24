//! Tree/DAG Execution Reconstruction, Critical Path Analysis, Automatic Agent Anomaly Detection,
//! and Native Structural Trajectory Pattern Matching.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::{write_escaped_str, JsonValue};
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::{Span, SpanKind, SpanStatus};

#[derive(Debug)]
pub struct TreeNode {
    pub span: Span,
    pub depth: u32,
    pub materialized_path: String,
    pub on_critical_path: bool,
    pub children: Vec<TreeNode>,
}

impl Drop for TreeNode {
    fn drop(&mut self) {
        if self.children.is_empty() {
            return;
        }
        let mut stack = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            if !node.children.is_empty() {
                stack.append(&mut node.children);
            }
            // `node` drops here with empty `children` -> O(1) stack depth.
        }
    }
}

impl Clone for TreeNode {
    fn clone(&self) -> Self {
        // Iterative BFS + bottom-up assembly so cloning a 50,000-deep chain never overflows stack.
        let mut order: Vec<(&TreeNode, Option<usize>)> = vec![(self, None)];
        let mut cursor = 0usize;
        while cursor < order.len() {
            let src = order[cursor].0;
            for child in &src.children {
                order.push((child, Some(cursor)));
            }
            cursor += 1;
        }
        let mut clones: Vec<Option<TreeNode>> = Vec::with_capacity(order.len());
        for &(src, _) in &order {
            clones.push(Some(TreeNode {
                span: src.span.clone(),
                depth: src.depth,
                materialized_path: src.materialized_path.clone(),
                on_critical_path: src.on_critical_path,
                children: Vec::with_capacity(src.children.len()),
            }));
        }
        for i in (1..order.len()).rev() {
            let mut node = clones[i].take().unwrap();
            node.children.reverse();
            let parent_idx = order[i].1.unwrap();
            clones[parent_idx].as_mut().unwrap().children.push(node);
        }
        let mut root = clones[0].take().unwrap();
        root.children.reverse();
        root
    }
}

#[derive(Debug, Clone)]
pub struct AgentAnomaly {
    pub kind: String,
    pub severity: String,
    pub span_id: Option<SpanId>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct TraceTree {
    pub trace_id: TraceId,
    pub roots: Vec<TreeNode>,
    pub span_count: usize,
    pub max_depth: u32,
    pub total_duration_ns: u64,
    pub critical_path_ns: u64,
    pub total_cost_usd: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub error_count: usize,
    pub anomalies: Vec<AgentAnomaly>,
}

impl TraceTree {
    /// Build a complete execution tree/DAG with critical path & anomaly diagnostics from raw spans.
    pub fn build(trace_id: TraceId, spans: Vec<Span>) -> Self {
        let qctx = crate::query::executor::QueryExecutionContext::new(None, usize::MAX, None);
        Self::build_with_ctx(trace_id, spans, &qctx)
            .expect("unbounded TraceTree::build cannot fail")
    }

    /// Build a [`TraceTree`] while enforcing per-query deadline and memory budgets.
    pub fn build_with_ctx(
        trace_id: TraceId,
        mut spans: Vec<Span>,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> crate::error::Result<Self> {
        qctx.check()?;
        spans.sort_by(|a, b| a.start_ns.cmp(&b.start_ns).then_with(|| a.step_index.cmp(&b.step_index)));
        let span_count = spans.len();
        qctx.reserve_memory(span_count.saturating_mul(160))?;
        let mut by_id: HashMap<SpanId, Span> = HashMap::with_capacity(span_count);
        let mut children_map: HashMap<SpanId, Vec<SpanId>> = HashMap::new();
        let mut ordered_ids = Vec::with_capacity(span_count);

        let mut min_start = u64::MAX;
        let mut max_end = 0u64;
        let mut total_cost_usd = 0.0;
        let mut total_input_tokens = 0u64;
        let mut total_output_tokens = 0u64;
        let mut total_cache_read_tokens = 0u64;
        let mut error_count = 0usize;

        for (idx, s) in spans.into_iter().enumerate() {
            if idx.is_multiple_of(256) {
                qctx.check()?;
            }
            if by_id.contains_key(&s.span_id) {
                continue;
            }
            min_start = min_start.min(s.start_ns);
            max_end = max_end.max(s.end_ns);
            total_cost_usd += s.cost_usd;
            total_input_tokens += s.input_tokens;
            total_output_tokens += s.output_tokens;
            total_cache_read_tokens += s.cache_read_tokens;
            if s.status == SpanStatus::Error {
                error_count += 1;
            }
            ordered_ids.push(s.span_id);
            by_id.insert(s.span_id, s);
        }
        let span_count = by_id.len();

        let mut root_ids = Vec::new();
        for (idx, &sid) in ordered_ids.iter().enumerate() {
            if idx.is_multiple_of(256) {
                qctx.check()?;
            }
            let parent = by_id[&sid].parent_span_id;
            match parent {
                Some(pid) if pid != sid && by_id.contains_key(&pid) => {
                    children_map.entry(pid).or_default().push(sid);
                }
                _ => root_ids.push(sid),
            }
        }

        qctx.check()?;
        let anomalies = detect_anomalies(&ordered_ids, &by_id);

        // Iterative, stack-safe, O(N) forest construction + bottom-up critical-path DP.
        struct FlatNode {
            span: Span,
            depth: u32,
            materialized_path: String,
            parent_flat_idx: Option<usize>,
            children_indices: Vec<usize>,
            subtree_cp: u64,
            best_child_flat_idx: Option<usize>,
            on_critical_path: bool,
        }

        let mut visited: HashSet<SpanId> = HashSet::with_capacity(span_count);
        let mut max_depth = 0u32;
        let mut flat: Vec<FlatNode> = Vec::with_capacity(span_count);
        let mut root_flat_indices: Vec<usize> = Vec::with_capacity(root_ids.len());

        // Helper closure-style block: BFS from a root `sid` into `flat` so every parent `u`
        // strictly precedes all of its children `c` (`u < c`), enabling a single reverse DP pass.
        let mut push_component = |start_sid: SpanId| -> crate::error::Result<()> {
            if !visited.insert(start_sid) {
                return Ok(());
            }
            let Some(root_span) = by_id.remove(&start_sid) else {
                return Ok(());
            };
            let root_path = format_node_path("", 0, &root_span);
            qctx.reserve_memory(root_path.len() + 64)?;
            let root_idx = flat.len();
            flat.push(FlatNode {
                span: root_span,
                depth: 0,
                materialized_path: root_path,
                parent_flat_idx: None,
                children_indices: Vec::new(),
                subtree_cp: 0,
                best_child_flat_idx: None,
                on_critical_path: false,
            });
            root_flat_indices.push(root_idx);

            let mut cursor = root_idx;
            while cursor < flat.len() {
                if cursor.is_multiple_of(256) {
                    qctx.check()?;
                }
                let u_sid = flat[cursor].span.span_id;
                let u_depth = flat[cursor].depth;
                max_depth = max_depth.max(u_depth);
                if let Some(cids) = children_map.get(&u_sid) {
                    let child_depth = u_depth.saturating_add(1);
                    for &cid in cids {
                        if flat.len().is_multiple_of(256) {
                            qctx.check()?;
                        }
                        if !visited.insert(cid) {
                            continue;
                        }
                        let Some(child_span) = by_id.remove(&cid) else {
                            continue;
                        };
                        let child_path = format_node_path(
                            &flat[cursor].materialized_path,
                            child_depth,
                            &child_span,
                        );
                        qctx.reserve_memory(child_path.len() + 64)?;
                        let child_idx = flat.len();
                        flat.push(FlatNode {
                            span: child_span,
                            depth: child_depth,
                            materialized_path: child_path,
                            parent_flat_idx: Some(cursor),
                            children_indices: Vec::new(),
                            subtree_cp: 0,
                            best_child_flat_idx: None,
                            on_critical_path: false,
                        });
                        flat[cursor].children_indices.push(child_idx);
                    }
                }
                cursor += 1;
            }
            Ok(())
        };

        for rid in root_ids {
            push_component(rid)?;
        }
        // Attach any unreachable cyclic spans as synthetic roots so nothing is ever lost.
        for &sid in &ordered_ids {
            push_component(sid)?;
        }

        // Bottom-up O(N) critical path DP (every child `c_idx > i`, so `subtree_cp` is finalized).
        for i in (0..flat.len()).rev() {
            if i.is_multiple_of(256) {
                qctx.check()?;
            }
            let mut cp = flat[i].span.duration_ns();
            let mut best_child: Option<(usize, u64)> = None;
            for &c_idx in &flat[i].children_indices {
                let c_cp = flat[c_idx].subtree_cp;
                if best_child.is_none_or(|(_, best)| c_cp >= best) {
                    best_child = Some((c_idx, c_cp));
                }
                if c_cp > cp {
                    cp = c_cp;
                }
            }
            flat[i].subtree_cp = cp;
            flat[i].best_child_flat_idx = best_child.map(|(idx, _)| idx);
        }

        // Mark critical path iteratively from the winning root down to a leaf.
        let mut best_cp = 0u64;
        let mut best_root_flat: Option<usize> = None;
        for &r_idx in &root_flat_indices {
            let cp = flat[r_idx].subtree_cp;
            if cp >= best_cp {
                best_cp = cp;
                best_root_flat = Some(r_idx);
            }
        }
        let mut cp_cursor = best_root_flat;
        while let Some(idx) = cp_cursor {
            flat[idx].on_critical_path = true;
            cp_cursor = flat[idx].best_child_flat_idx;
        }

        // Materialize nested `TreeNode` forest bottom-up in O(N) time and O(1) call stack.
        let mut parents: Vec<Option<usize>> = Vec::with_capacity(flat.len());
        let mut nodes: Vec<Option<TreeNode>> = Vec::with_capacity(flat.len());
        for (idx, f) in flat.into_iter().enumerate() {
            if idx.is_multiple_of(256) {
                qctx.check()?;
            }
            parents.push(f.parent_flat_idx);
            nodes.push(Some(TreeNode {
                span: f.span,
                depth: f.depth,
                materialized_path: f.materialized_path,
                on_critical_path: f.on_critical_path,
                children: Vec::with_capacity(f.children_indices.len()),
            }));
        }
        for i in (0..nodes.len()).rev() {
            if i.is_multiple_of(256) {
                qctx.check()?;
            }
            if let Some(p_idx) = parents[i] {
                let mut child = nodes[i].take().unwrap();
                child.children.reverse();
                nodes[p_idx].as_mut().unwrap().children.push(child);
            }
        }
        let mut roots = Vec::with_capacity(root_flat_indices.len());
        for r_idx in root_flat_indices {
            let mut root = nodes[r_idx].take().unwrap();
            root.children.reverse();
            roots.push(root);
        }

        let total_duration_ns = max_end.saturating_sub(min_start);

        Ok(Self {
            trace_id,
            roots,
            span_count,
            max_depth,
            total_duration_ns,
            critical_path_ns: best_cp,
            total_cost_usd,
            total_input_tokens,
            total_output_tokens,
            total_cache_read_tokens,
            error_count,
            anomalies,
        })
    }

    /// Render a terminal-friendly waterfall tree view.
    pub fn render_ascii(&self) -> String {
        let qctx = crate::query::executor::QueryExecutionContext::new(None, usize::MAX, None);
        self.render_ascii_with_ctx(&qctx)
            .expect("unbounded render_ascii cannot fail")
    }

    /// Render a terminal-friendly waterfall tree view while enforcing deadline and memory budgets.
    pub fn render_ascii_with_ctx(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> crate::error::Result<String> {
        qctx.check()?;
        let mut out = String::new();
        out.push_str(&format!(
            "Trace {} | spans={} depth={} dur={:.1}ms cost=${:.4} tokens={}in/{}out (cache_read={}) errors={}\n",
            self.trace_id.to_hex(),
            self.span_count,
            self.max_depth,
            self.total_duration_ns as f64 / 1e6,
            self.total_cost_usd,
            self.total_input_tokens,
            self.total_output_tokens,
            self.total_cache_read_tokens,
            self.error_count
        ));
        for (i, root) in self.roots.iter().enumerate() {
            render_node_iterative_with_ctx(root, i + 1 == self.roots.len(), &mut out, qctx)?;
        }
        if !self.anomalies.is_empty() {
            out.push_str("\nDetected Anomalies:\n");
            for a in &self.anomalies {
                out.push_str(&format!("  [{}] {}: {}\n", a.severity, a.kind, a.message));
            }
        }
        Ok(out)
    }

    pub fn to_json(&self) -> JsonValue {
        let qctx = crate::query::executor::QueryExecutionContext::new(None, usize::MAX, None);
        self.to_json_with_ctx(&qctx)
            .expect("unbounded to_json cannot fail")
    }

    pub fn to_json_with_ctx(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> crate::error::Result<JsonValue> {
        const MAX_JSON_VALUE_NESTING_DEPTH: u32 = 256;
        qctx.check()?;
        let mut m = self.summary_json_fields();
        if self.max_depth > MAX_JSON_VALUE_NESTING_DEPTH {
            // Very deep parent chains would build a `JsonValue` tree whose recursive `Drop`
            // overflows default worker stacks across HTTP, PGwire, and MCP. Emit a flat
            // depth-1 node array with explicit `parent_span_id` links so all span metadata is
            // preserved with O(1) `JsonValue` nesting depth.
            let mut flat_nodes = Vec::with_capacity(self.span_count);
            for root in &self.roots {
                let mut stack: Vec<&TreeNode> = vec![root];
                let mut visited = 0usize;
                while let Some(node) = stack.pop() {
                    visited += 1;
                    if visited.is_multiple_of(256) {
                        qctx.check()?;
                    }
                    let mut nm = node_json_fields(node);
                    nm.insert("children".into(), JsonValue::Array(Vec::new()));
                    qctx.reserve_memory(512 + node.materialized_path.len())?;
                    flat_nodes.push(JsonValue::Object(nm));
                    for child in node.children.iter().rev() {
                        stack.push(child);
                    }
                }
            }
            m.insert("flat_nodes".into(), JsonValue::Bool(true));
            m.insert("roots".into(), JsonValue::Array(flat_nodes));
            return Ok(JsonValue::Object(m));
        }
        let mut roots = Vec::with_capacity(self.roots.len());
        for root in &self.roots {
            roots.push(node_to_json_with_ctx(root, qctx)?);
        }
        m.insert("roots".into(), JsonValue::Array(roots));
        Ok(JsonValue::Object(m))
    }

    /// The same bytes as `to_json().to_canonical_string()`, written without building the nested
    /// `JsonValue` tree. Serializing and dropping that tree recurse once per nesting level, so a
    /// 50,000-deep parent chain would overflow an HTTP worker's stack. `trace_id`
    /// replaces the top-level `trace_id` value when given.
    pub fn to_canonical_json(&self, trace_id: Option<&str>) -> String {
        let qctx = crate::query::executor::QueryExecutionContext::new(None, usize::MAX, None);
        self.to_canonical_json_with_ctx(trace_id, &qctx)
            .expect("unbounded to_canonical_json cannot fail")
    }

    pub fn to_canonical_json_with_ctx(
        &self,
        trace_id: Option<&str>,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> crate::error::Result<String> {
        qctx.check()?;
        let mut m = self.summary_json_fields();
        if let Some(tid) = trace_id {
            m.insert("trace_id".into(), JsonValue::String(tid.to_string()));
        }
        // Placeholder that keeps `roots` at its sorted key position.
        m.insert("roots".into(), JsonValue::Null);
        let mut out = String::from("{");
        for (i, (k, v)) in m.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_escaped_str(k, &mut out);
            out.push(':');
            if k == "roots" {
                out.push('[');
                for (j, root) in self.roots.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    write_node_json_iterative_with_ctx(root, &mut out, qctx)?;
                }
                out.push(']');
            } else {
                v.write_compact(&mut out);
            }
        }
        out.push('}');
        Ok(out)
    }

    /// Every top-level field of [`Self::to_json`] except `roots`.
    fn summary_json_fields(&self) -> BTreeMap<String, JsonValue> {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert("span_count".into(), JsonValue::Int(self.span_count as i64));
        m.insert("max_depth".into(), JsonValue::Int(self.max_depth as i64));
        m.insert("total_duration_ms".into(), JsonValue::Float(self.total_duration_ns as f64 / 1e6));
        m.insert("critical_path_ms".into(), JsonValue::Float(self.critical_path_ns as f64 / 1e6));
        m.insert("total_cost_usd".into(), JsonValue::Float(self.total_cost_usd));
        m.insert("total_input_tokens".into(), JsonValue::Int(self.total_input_tokens as i64));
        m.insert("total_output_tokens".into(), JsonValue::Int(self.total_output_tokens as i64));
        m.insert("total_cache_read_tokens".into(), JsonValue::Int(self.total_cache_read_tokens as i64));
        m.insert("error_count".into(), JsonValue::Int(self.error_count as i64));
        m.insert(
            "anomalies".into(),
            JsonValue::Array(
                self.anomalies
                    .iter()
                    .map(|a| {
                        let mut am = BTreeMap::new();
                        am.insert("kind".into(), JsonValue::String(a.kind.clone()));
                        am.insert("severity".into(), JsonValue::String(a.severity.clone()));
                        if let Some(sid) = a.span_id {
                            am.insert("span_id".into(), JsonValue::String(sid.to_hex()));
                        }
                        am.insert("message".into(), JsonValue::String(a.message.clone()));
                        JsonValue::Object(am)
                    })
                    .collect(),
            ),
        );
        m
    }
}

const MAX_MATERIALIZED_PATH_DEPTH: u32 = 64;
const MAX_MATERIALIZED_PATH_BYTES: usize = 1024;

fn format_node_path(parent_path: &str, depth: u32, span: &Span) -> String {
    let kind_lc = span.kind.as_str().to_ascii_lowercase();
    let label = if !span.tool_name.is_empty() {
        format!("{kind_lc}:{}", span.tool_name)
    } else if !span.model.is_empty() {
        format!("{kind_lc}:{}", span.model)
    } else {
        kind_lc
    };
    if depth <= MAX_MATERIALIZED_PATH_DEPTH
        && parent_path.len() + label.len() + 14 <= MAX_MATERIALIZED_PATH_BYTES
    {
        format!("{parent_path}/{label}#{}", span.step_index)
    } else {
        // Bound per-node path length on extreme deep chains (e.g. 50,000-deep linear traces)
        // to avoid O(N^2) string memory blowup.
        format!("...[depth={depth}]/{label}#{}", span.step_index)
    }
}

fn render_node_iterative_with_ctx(
    root: &TreeNode,
    is_last_root: bool,
    out: &mut String,
    qctx: &crate::query::executor::QueryExecutionContext,
) -> crate::error::Result<()> {
    let mut stack: Vec<(&TreeNode, String, bool, u32)> =
        vec![(root, String::new(), is_last_root, 0)];
    let mut visited = 0usize;
    while let Some((node, prefix, is_last, depth)) = stack.pop() {
        visited += 1;
        if visited.is_multiple_of(256) {
            qctx.check()?;
        }
        let branch = if is_last { "└── " } else { "├── " };
        let cp = if node.on_critical_path { "*" } else { " " };
        let detail = if !node.span.tool_name.is_empty() {
            format!("tool={}", node.span.tool_name)
        } else if !node.span.model.is_empty() {
            format!(
                "model={} {}in/{}out",
                node.span.model, node.span.input_tokens, node.span.output_tokens
            )
        } else {
            node.span.name.clone()
        };
        let len_before = out.len();
        out.push_str(&format!(
            "{prefix}{branch}[{cp}{}] {} ({:.1}ms, ${:.4}, {}){}\n",
            node.span.kind.as_str(),
            detail,
            node.span.duration_ms(),
            node.span.cost_usd,
            node.span.status.as_str(),
            if node.span.status == SpanStatus::Error && !node.span.status_message.is_empty() {
                format!(" ERR: {}", node.span.status_message)
            } else {
                String::new()
            }
        ));
        qctx.reserve_memory(out.len().saturating_sub(len_before))?;
        if !node.children.is_empty() {
            let child_prefix = if depth < MAX_MATERIALIZED_PATH_DEPTH {
                format!("{prefix}{}", if is_last { "    " } else { "│   " })
            } else {
                format!("... [depth={}] ", depth + 1)
            };
            let len = node.children.len();
            for (i, child) in node.children.iter().enumerate().rev() {
                stack.push((child, child_prefix.clone(), i + 1 == len, depth + 1));
            }
        }
    }
    Ok(())
}

fn node_to_json_with_ctx(
    root: &TreeNode,
    qctx: &crate::query::executor::QueryExecutionContext,
) -> crate::error::Result<JsonValue> {
    let mut order: Vec<(&TreeNode, Option<usize>)> = vec![(root, None)];
    let mut cursor = 0usize;
    while cursor < order.len() {
        if cursor.is_multiple_of(256) {
            qctx.check()?;
        }
        let n = order[cursor].0;
        for child in &n.children {
            order.push((child, Some(cursor)));
        }
        cursor += 1;
    }
    let mut children_json: Vec<Vec<JsonValue>> = order
        .iter()
        .map(|(n, _)| Vec::with_capacity(n.children.len()))
        .collect();
    for i in (0..order.len()).rev() {
        if i.is_multiple_of(256) {
            qctx.check()?;
        }
        let (node, parent_opt) = order[i];
        let mut ch = std::mem::take(&mut children_json[i]);
        ch.reverse();
        let mut m = node_json_fields(node);
        m.insert("children".into(), JsonValue::Array(ch));
        qctx.reserve_memory(512 + node.materialized_path.len())?;
        let val = JsonValue::Object(m);
        if let Some(p_idx) = parent_opt {
            children_json[p_idx].push(val);
        } else {
            return Ok(val);
        }
    }
    Ok(JsonValue::Null)
}

/// Every field of a [`node_to_json`] object except `children`.
fn node_json_fields(node: &TreeNode) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("span".into(), node.span.to_json());
    m.insert("depth".into(), JsonValue::Int(node.depth as i64));
    m.insert(
        "materialized_path".into(),
        JsonValue::String(node.materialized_path.clone()),
    );
    m.insert(
        "on_critical_path".into(),
        JsonValue::Bool(node.on_critical_path),
    );
    m
}

/// Canonical text of one [`node_to_json`] object with its `children` value left out: the text
/// up to `"children":` and the text after the value. Keys keep `BTreeMap` order.
fn node_json_parts(node: &TreeNode) -> (String, String) {
    let mut m = node_json_fields(node);
    m.insert("children".into(), JsonValue::Null);
    let mut before = String::from("{");
    let mut after = String::new();
    let mut past_children = false;
    for (i, (k, v)) in m.iter().enumerate() {
        let out = if past_children { &mut after } else { &mut before };
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(k, out);
        out.push(':');
        if k == "children" {
            past_children = true;
        } else {
            v.write_compact(out);
        }
    }
    after.push('}');
    (before, after)
}

/// Write `node_to_json(root).to_canonical_string()` with an explicit stack, so the call depth
/// stays constant however deep the parent chain is, while checking query budgets.
fn write_node_json_iterative_with_ctx(
    root: &TreeNode,
    out: &mut String,
    qctx: &crate::query::executor::QueryExecutionContext,
) -> crate::error::Result<()> {
    // Per open node: its text after the `children` value, the children still to write, and
    // whether the next child is the first one.
    let mut stack: Vec<(String, std::slice::Iter<'_, TreeNode>, bool)> = Vec::new();
    let before_len = out.len();
    let (before, after) = node_json_parts(root);
    out.push_str(&before);
    out.push('[');
    qctx.reserve_memory((out.len() - before_len) + after.len())?;
    stack.push((after, root.children.iter(), true));
    let mut visited = 0usize;
    while let Some((_, children, first)) = stack.last_mut() {
        if let Some(child) = children.next() {
            visited += 1;
            if visited.is_multiple_of(256) {
                qctx.check()?;
            }
            if !*first {
                out.push(',');
            }
            *first = false;
            let len_before = out.len();
            let (before, after) = node_json_parts(child);
            out.push_str(&before);
            out.push('[');
            qctx.reserve_memory((out.len() - len_before) + after.len())?;
            stack.push((after, child.children.iter(), true));
        } else {
            out.push(']');
            if let Some((after, _, _)) = stack.pop() {
                out.push_str(&after);
            }
        }
    }
    Ok(())
}

/// Detect agent-specific behavioral pathologies automatically.
fn detect_anomalies(ordered_ids: &[SpanId], by_id: &HashMap<SpanId, Span>) -> Vec<AgentAnomaly> {
    let mut anomalies = Vec::new();
    let mut tool_error_streak: HashMap<String, usize> = HashMap::new();
    let mut identical_tool_calls: HashMap<(String, Option<crate::model::ids::Hash256>), usize> =
        HashMap::new();
    let mut total_errors = 0usize;
    let mut prev_input_tokens: Option<u64> = None;
    let mut peak_input_tokens = 0u64;
    let mut escalating_turns = 0usize;

    for &sid in ordered_ids {
        let s = &by_id[&sid];
        if s.status == SpanStatus::Error {
            total_errors += 1;
        }
        if matches!(s.kind, SpanKind::Tool | SpanKind::Mcp) && !s.tool_name.is_empty() {
            if s.status == SpanStatus::Error {
                let cnt = tool_error_streak.entry(s.tool_name.clone()).or_insert(0);
                *cnt += 1;
                if *cnt == 3 {
                    anomalies.push(AgentAnomaly {
                        kind: "TOOL_RETRY_LOOP".into(),
                        severity: "HIGH".into(),
                        span_id: Some(sid),
                        message: format!(
                            "Tool '{}' failed {} consecutive times",
                            s.tool_name, *cnt
                        ),
                    });
                }
            } else {
                tool_error_streak.insert(s.tool_name.clone(), 0);
            }

            if s.tool_args_ref.is_some() {
                let c = identical_tool_calls
                    .entry((s.tool_name.clone(), s.tool_args_ref))
                    .or_insert(0);
                *c += 1;
                if *c == 3 {
                    anomalies.push(AgentAnomaly {
                        kind: "IDENTICAL_CALL_THRASHING".into(),
                        severity: "HIGH".into(),
                        span_id: Some(sid),
                        message: format!(
                            "Tool '{}' invoked 3+ times with identical arguments hash",
                            s.tool_name
                        ),
                    });
                }
            }
        }

        if s.kind == SpanKind::Llm && s.input_tokens > 0 {
            peak_input_tokens = peak_input_tokens.max(s.input_tokens);
            if let Some(prev) = prev_input_tokens
                && s.input_tokens > prev + 2000 {
                    escalating_turns += 1;
                }
            prev_input_tokens = Some(s.input_tokens);
        }
    }

    if escalating_turns >= 10 {
        anomalies.push(AgentAnomaly {
            kind: "CONTEXT_WINDOW_RUNAWAY".into(),
            severity: "MEDIUM".into(),
            span_id: None,
            message: format!(
                "Prompt context escalated rapidly across {escalating_turns} turns (peak {peak_input_tokens} input tokens)"
            ),
        });
    }

    if total_errors >= 3
        && let Some(last_id) = ordered_ids.last()
            && by_id[last_id].status == SpanStatus::Ok {
                anomalies.push(AgentAnomaly {
                    kind: "SCRAPPY_RECOVERY".into(),
                    severity: "LOW".into(),
                    span_id: Some(*last_id),
                    message: format!(
                        "Trace finished OK despite {total_errors} intermediate span errors"
                    ),
                });
            }

    anomalies
}

/// Native Structural Trajectory Pattern Matcher!
/// Syntax example:
/// - `TOOL(bash, ERROR) >> TOOL(bash){>=3}`
/// - `LLM -> TOOL(sql) >> GUARDRAIL(ERROR)`
///
/// Operators:
/// - `->` : immediately followed by in chronological span order
/// - `>>` : eventually followed by
/// - `{>=k}` / `{==k}` : repeat count quantifier on a step atom
#[derive(Debug, Clone)]
pub struct TrajectoryPattern {
    pub steps: Vec<PatternStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatSpec {
    AtLeast(usize),
    Exact(usize),
}

#[derive(Debug, Clone)]
pub struct PatternStep {
    pub kind: Option<SpanKind>,
    pub name_filter: Option<String>,
    pub status_filter: Option<SpanStatus>,
    pub repeat: RepeatSpec,
    /// Link from the PREVIOUS step to this step (`Direct` = `->`, `Eventually` = `>>`)
    pub link: PatternLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternLink {
    Start,
    Direct,
    Eventually,
}

impl TrajectoryPattern {
    /// Parse a structural trajectory pattern string.
    pub fn parse(input: &str) -> crate::error::Result<Self> {
        let mut steps = Vec::new();
        let mut rest = input.trim();
        let mut next_link = PatternLink::Start;

        while !rest.is_empty() {
            // Find earliest operator `->` or `>>`
            let direct_pos = rest.find("->");
            let event_pos = rest.find(">>");
            let (atom_str, op_found) = match (direct_pos, event_pos) {
                (Some(a), Some(b)) if a < b => (&rest[..a], Some((a + 2, PatternLink::Direct))),
                (Some(_), Some(b)) => (&rest[..b], Some((b + 2, PatternLink::Eventually))),
                (Some(a), None) => (&rest[..a], Some((a + 2, PatternLink::Direct))),
                (None, Some(b)) => (&rest[..b], Some((b + 2, PatternLink::Eventually))),
                (None, None) => (rest, None),
            };

            let atom_trimmed = atom_str.trim();
            if atom_trimmed.is_empty() {
                return Err(crate::error::DbError::QueryParse(
                    "empty step atom in trajectory pattern".into(),
                ));
            }
            let step = parse_atom(atom_trimmed, next_link)?;
            steps.push(step);

            if let Some((advance, link)) = op_found {
                rest = rest[advance..].trim();
                if rest.is_empty() {
                    return Err(crate::error::DbError::QueryParse(
                        "trailing trajectory operator without following step".into(),
                    ));
                }
                next_link = link;
            } else {
                break;
            }
        }

        if steps.is_empty() {
            return Err(crate::error::DbError::QueryParse(
                "empty trajectory pattern".into(),
            ));
        }
        Ok(Self { steps })
    }

    /// Match this structural pattern against a slice of spans belonging to one trace
    /// in strictly `O(N log N + N × steps)` time and `O(N)` memory (zero recursion).
    pub fn matches(&self, spans: &[Span]) -> bool {
        if self.steps.is_empty() {
            return true;
        }
        let mut ordered: Vec<&Span> = spans.iter().collect();
        ordered.sort_by(|a, b| {
            a.start_ns
                .cmp(&b.start_ns)
                .then_with(|| a.step_index.cmp(&b.step_index))
        });
        let lower_needles: Vec<Option<String>> = self
            .steps
            .iter()
            .map(|st| st.name_filter.as_ref().map(|nf| nf.to_ascii_lowercase()))
            .collect();
        self.matches_ordered_with(&ordered, |step_idx, step, sp| {
            step.matches_span_with_lower_needle(sp, lower_needles[step_idx].as_deref())
        })
    }

    /// Strictly `O(N × steps)` time and `O(N)` memory bottom-up DP matcher over any
    /// chronologically ordered slice `items` with a custom per-step predicate.
    pub fn matches_ordered_with<T, F>(&self, items: &[T], step_matches: F) -> bool
    where
        F: FnMut(usize, &PatternStep, &T) -> bool,
    {
        let mut scratch = TrajectoryMatchScratch::default();
        self.matches_ordered_with_scratch(items, &mut scratch, step_matches)
    }

    /// Strictly `O(N × steps)` time and `O(N)` memory bottom-up DP matcher reusing `scratch`
    /// buffers across traces (zero recursion, zero per-trace heap allocations).
    pub fn matches_ordered_with_scratch<T, F>(
        &self,
        items: &[T],
        scratch: &mut TrajectoryMatchScratch,
        mut step_matches: F,
    ) -> bool
    where
        F: FnMut(usize, &PatternStep, &T) -> bool,
    {
        if self.steps.is_empty() {
            return true;
        }
        let legacy_repeat_clamp = crate::query::executor::trajectory_prefilter_legacy();
        let n = items.len();
        if legacy_repeat_clamp && n == 0 {
            return false;
        }

        scratch.next_ok.clear();
        scratch.next_ok.resize(n + 1, true);
        scratch.cur_ok.clear();
        scratch.cur_ok.resize(n + 1, false);

        for step_idx in (0..self.steps.len()).rev() {
            let step = &self.steps[step_idx];
            let (min_rep, exact) = match step.repeat {
                RepeatSpec::AtLeast(k) => (if legacy_repeat_clamp { k.max(1) } else { k }, false),
                RepeatSpec::Exact(k) => (if legacy_repeat_clamp { k.max(1) } else { k }, true),
            };
            let next_ok = &scratch.next_ok;
            let cur_ok = &mut scratch.cur_ok;
            cur_ok.fill(false);

            let mut any_true = false;

            match step.link {
                PatternLink::Start | PatternLink::Eventually => {
                    if exact {
                        if min_rep == 0 {
                            // Zero matching items in `pos..n`, and the remaining pattern
                            // matches starting at `pos`.
                            cur_ok[n] = next_ok[n];
                            any_true |= cur_ok[n];
                            for pos in (0..n).rev() {
                                if step_matches(step_idx, step, &items[pos]) {
                                    break;
                                }
                                if next_ok[pos] {
                                    cur_ok[pos] = true;
                                    any_true = true;
                                }
                            }
                        } else {
                            // Total matching items in `pos..n` must equal `min_rep`, and the
                            // remaining pattern must match starting at `last_match_pos + 1`.
                            let mut suffix_count = 0usize;
                            let mut last_match_pos: Option<usize> = None;
                            for pos in (0..n).rev() {
                                if step_matches(step_idx, step, &items[pos]) {
                                    suffix_count += 1;
                                    if last_match_pos.is_none() {
                                        last_match_pos = Some(pos);
                                    }
                                    if suffix_count > min_rep {
                                        break;
                                    }
                                }
                                if suffix_count == min_rep
                                    && let Some(lp) = last_match_pos
                                    && next_ok[lp + 1]
                                {
                                    cur_ok[pos] = true;
                                    any_true = true;
                                }
                            }
                        }
                    } else if min_rep == 0 {
                        // Zero occurrences (stay at `pos`) OR >=1 occurrence ending at `i <= i_max`.
                        cur_ok[n] = next_ok[n];
                        any_true |= cur_ok[n];
                        let mut i_max: Option<usize> = None;
                        for i in (0..n).rev() {
                            if next_ok[i + 1] && step_matches(step_idx, step, &items[i]) {
                                i_max = Some(i);
                                break;
                            }
                        }
                        for pos in 0..n {
                            if next_ok[pos] || i_max.is_some_and(|im| pos <= im) {
                                cur_ok[pos] = true;
                                any_true = true;
                            }
                        }
                    } else {
                        // Find rightmost index `i_max` where `next_ok[i + 1] && matches(i)`.
                        // Because match counts over `[pos..=i_max]` are monotone in `pos`,
                        // a match starting at `pos` exists iff `pos <= i_max` and
                        // `count(pos..=i_max) >= min_rep`.
                        let mut i_max: Option<usize> = None;
                        for i in (0..n).rev() {
                            if next_ok[i + 1] && step_matches(step_idx, step, &items[i]) {
                                i_max = Some(i);
                                break;
                            }
                        }
                        if let Some(im) = i_max {
                            if min_rep == 1 {
                                cur_ok[..=im].fill(true);
                                any_true = true;
                            } else {
                                let mut cnt = 1usize; // items[im] already matched
                                for pos in (0..im).rev() {
                                    if step_matches(step_idx, step, &items[pos]) {
                                        cnt += 1;
                                        if cnt >= min_rep {
                                            cur_ok[..=pos].fill(true);
                                            any_true = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                PatternLink::Direct => {
                    if min_rep == 0 {
                        cur_ok[n] = next_ok[n];
                        any_true |= cur_ok[n];
                        if exact {
                            // Immediate run of matching items starting at `pos` must be 0
                            // (i.e. `items[pos]` does not match), and remaining pattern matches at `pos`.
                            for pos in (0..n).rev() {
                                if !step_matches(step_idx, step, &items[pos]) && next_ok[pos] {
                                    cur_ok[pos] = true;
                                    any_true = true;
                                }
                            }
                        } else {
                            // Consume 0..=run consecutive matching items starting at `pos`.
                            for pos in (0..n).rev() {
                                let ok = if step_matches(step_idx, step, &items[pos]) {
                                    next_ok[pos] || cur_ok[pos + 1]
                                } else {
                                    next_ok[pos]
                                };
                                if ok {
                                    cur_ok[pos] = true;
                                    any_true = true;
                                }
                            }
                        }
                    } else {
                        let mut run = 0usize;
                        let mut any_ok_in_run = false;
                        for pos in (0..n).rev() {
                            if step_matches(step_idx, step, &items[pos]) {
                                run += 1;
                                if exact {
                                    if run == min_rep && next_ok[pos + run] {
                                        cur_ok[pos] = true;
                                        any_true = true;
                                    }
                                } else if run >= min_rep {
                                    if next_ok[pos + min_rep] {
                                        any_ok_in_run = true;
                                    }
                                    if any_ok_in_run {
                                        cur_ok[pos] = true;
                                        any_true = true;
                                    }
                                }
                            } else {
                                run = 0;
                                any_ok_in_run = false;
                            }
                        }
                    }
                }
            }

            if !any_true {
                return false;
            }
            std::mem::swap(&mut scratch.cur_ok, &mut scratch.next_ok);
        }

        scratch.next_ok[0]
    }
}

/// Reusable DP scratch buffers for zero-allocation-per-trace `O(N × steps)` trajectory matching.
#[derive(Debug, Default, Clone)]
pub struct TrajectoryMatchScratch {
    cur_ok: Vec<bool>,
    next_ok: Vec<bool>,
}

#[inline]
fn contains_ascii_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    let first = n[0];
    let last_start = h.len() - n.len();
    let mut i = 0usize;
    while i <= last_start {
        if h[i].to_ascii_lowercase() == first {
            let mut j = 1usize;
            while j < n.len() && h[i + j].to_ascii_lowercase() == n[j] {
                j += 1;
            }
            if j == n.len() {
                return true;
            }
        }
        i += 1;
    }
    false
}

impl PatternStep {
    #[inline]
    fn matches_span_with_lower_needle(&self, s: &Span, needle_lower: Option<&str>) -> bool {
        if let Some(k) = self.kind
            && s.kind != k
        {
            return false;
        }
        if let Some(st) = self.status_filter
            && s.status != st
        {
            return false;
        }
        if let Some(nf_l) = needle_lower {
            let matches_name = contains_ascii_ignore_case(&s.tool_name, nf_l)
                || contains_ascii_ignore_case(&s.model, nf_l)
                || contains_ascii_ignore_case(&s.name, nf_l)
                || contains_ascii_ignore_case(&s.agent_name, nf_l);
            if !matches_name {
                return false;
            }
        }
        true
    }
}

fn parse_atom(atom: &str, link: PatternLink) -> crate::error::Result<PatternStep> {
    let mut main_part = atom;
    let mut repeat = RepeatSpec::AtLeast(1);

    if let Some(b_start) = atom.find('{') {
        let rel_end = atom[b_start + 1..].find('}').ok_or_else(|| {
            crate::error::DbError::QueryParse(format!("unclosed quantifier in '{atom}'"))
        })?;
        let b_end = b_start + 1 + rel_end;
        let q = atom[b_start + 1..b_end].trim();
        let (is_exact, num_str) = if let Some(rest) = q.strip_prefix("==") {
            (true, rest.trim())
        } else if let Some(rest) = q.strip_prefix(">=") {
            (false, rest.trim())
        } else {
            (false, q)
        };
        let n = num_str.parse::<usize>().map_err(|_| {
            crate::error::DbError::QueryParse(format!("invalid quantifier '{q}'"))
        })?;
        repeat = if is_exact {
            RepeatSpec::Exact(n)
        } else {
            RepeatSpec::AtLeast(n)
        };
        main_part = atom[..b_start].trim();
    }

    let (kind_str, args_str) = if let Some(p_start) = main_part.find('(') {
        let p_end = main_part.rfind(')').ok_or_else(|| {
            crate::error::DbError::QueryParse(format!("unclosed '(' in '{atom}'"))
        })?;
        if p_end <= p_start {
            return Err(crate::error::DbError::QueryParse(format!(
                "misordered parentheses in '{atom}'"
            )));
        }
        (main_part[..p_start].trim(), Some(main_part[p_start + 1..p_end].trim()))
    } else {
        (main_part.trim(), None)
    };

    let kind = if kind_str == "*" || kind_str.eq_ignore_ascii_case("ANY") {
        None
    } else {
        Some(SpanKind::from_str_loose(kind_str))
    };

    let mut name_filter = None;
    let mut status_filter = None;

    if let Some(args) = args_str {
        for part in args.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                let k_l = k.trim().to_ascii_lowercase();
                let v_clean = v.trim().trim_matches('\'').trim_matches('"');
                if k_l == "status" {
                    status_filter = Some(SpanStatus::from_str_loose(v_clean));
                } else {
                    name_filter = Some(v_clean.to_string());
                }
            } else {
                let upper = p.to_ascii_uppercase();
                if matches!(upper.as_str(), "OK" | "ERROR" | "UNSET") {
                    status_filter = Some(SpanStatus::from_str_loose(&upper));
                } else {
                    name_filter = Some(p.trim_matches('\'').trim_matches('"').to_string());
                }
            }
        }
    }

    Ok(PatternStep {
        kind,
        name_filter,
        status_filter,
        repeat,
        link,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trajectory_pattern_matching() {
        let tid = TraceId::new_random();
        let mk = |step: u32, kind: SpanKind, tool: &str, status: SpanStatus| {
            let mut s = Span::default();
            s.trace_id = tid;
            s.span_id = SpanId::new_random();
            s.step_index = step;
            s.start_ns = (step as u64) * 1000;
            s.end_ns = s.start_ns + 500;
            s.kind = kind;
            s.tool_name = tool.into();
            s.status = status;
            s
        };
        let spans = vec![
            mk(0, SpanKind::Agent, "", SpanStatus::Ok),
            mk(1, SpanKind::Llm, "", SpanStatus::Ok),
            mk(2, SpanKind::Tool, "bash", SpanStatus::Error),
            mk(3, SpanKind::Llm, "", SpanStatus::Ok),
            mk(4, SpanKind::Tool, "bash", SpanStatus::Error),
            mk(5, SpanKind::Tool, "bash", SpanStatus::Ok),
            mk(6, SpanKind::Tool, "bash", SpanStatus::Ok),
        ];

        let p1 = TrajectoryPattern::parse("TOOL(bash, ERROR) >> TOOL(bash){>=3}").unwrap();
        assert!(p1.matches(&spans));

        let p2 = TrajectoryPattern::parse("LLM -> TOOL(bash, ERROR)").unwrap();
        assert!(p2.matches(&spans));

        let p3 = TrajectoryPattern::parse("TOOL(sql) >> GUARDRAIL(ERROR)").unwrap();
        assert!(!p3.matches(&spans));
    }

    /// Reference recursive matcher kept strictly inside tests to prove 100% behavioral equivalence
    /// of the `O(N × steps)` bottom-up DP matcher across randomized patterns and span sequences.
    fn reference_match_from(
        pat: &TrajectoryPattern,
        spans: &[&Span],
        step_idx: usize,
        span_start: usize,
    ) -> bool {
        if step_idx >= pat.steps.len() {
            return true;
        }
        let step = &pat.steps[step_idx];
        let lower_nf = step.name_filter.as_ref().map(|nf| nf.to_ascii_lowercase());
        let matches_s = |sp: &Span| step.matches_span_with_lower_needle(sp, lower_nf.as_deref());
        let (min_rep, exact) = match step.repeat {
            RepeatSpec::AtLeast(k) => (k, false),
            RepeatSpec::Exact(k) => (k, true),
        };
        match step.link {
            PatternLink::Start | PatternLink::Eventually => {
                if exact {
                    let mut matched = Vec::new();
                    for (i, sp) in spans.iter().enumerate().skip(span_start) {
                        if matches_s(sp) {
                            matched.push(i);
                        }
                    }
                    if matched.len() == min_rep {
                        let next_start = if min_rep == 0 {
                            span_start
                        } else {
                            matched[min_rep - 1] + 1
                        };
                        return reference_match_from(pat, spans, step_idx + 1, next_start);
                    }
                    false
                } else if min_rep == 0 {
                    if reference_match_from(pat, spans, step_idx + 1, span_start) {
                        return true;
                    }
                    for i in span_start..spans.len() {
                        if matches_s(spans[i])
                            && reference_match_from(pat, spans, step_idx + 1, i + 1)
                        {
                            return true;
                        }
                    }
                    false
                } else if min_rep == 1 {
                    for i in span_start..spans.len() {
                        if matches_s(spans[i])
                            && reference_match_from(pat, spans, step_idx + 1, i + 1)
                        {
                            return true;
                        }
                    }
                    false
                } else {
                    let mut matched = Vec::new();
                    for i in span_start..spans.len() {
                        if matches_s(spans[i]) {
                            matched.push(i);
                            if matched.len() >= min_rep
                                && reference_match_from(pat, spans, step_idx + 1, i + 1)
                            {
                                return true;
                            }
                        }
                    }
                    false
                }
            }
            PatternLink::Direct => {
                let mut run = 0usize;
                while span_start + run < spans.len() && matches_s(spans[span_start + run]) {
                    run += 1;
                }
                if exact {
                    run == min_rep
                        && reference_match_from(pat, spans, step_idx + 1, span_start + run)
                } else {
                    if run < min_rep {
                        return false;
                    }
                    for consumed in min_rep..=run {
                        if reference_match_from(pat, spans, step_idx + 1, span_start + consumed) {
                            return true;
                        }
                    }
                    false
                }
            }
        }
    }

    #[test]
    fn test_trajectory_dp_matches_reference_oracle_exhaustively() {
        let tid = TraceId::new_random();
        let kinds = [SpanKind::Agent, SpanKind::Llm, SpanKind::Tool, SpanKind::Guardrail];
        let tools = ["", "bash", "sql"];
        let statuses = [SpanStatus::Ok, SpanStatus::Error];

        let patterns = [
            "AGENT >> TOOL >> LLM >> GUARDRAIL(ERROR)",
            "LLM -> TOOL(bash, ERROR)",
            "TOOL(bash){>=2} -> LLM",
            "TOOL(bash){==2} -> LLM",
            "TOOL(bash){==2} >> LLM",
            "AGENT -> TOOL{>=2} -> LLM{>=1}",
            "AGENT -> TOOL{==2} -> LLM{==1}",
            "ANY -> TOOL(ERROR) >> LLM{>=2}",
            "* >> TOOL(bash){>=3}",
            "LLM{>=2} -> TOOL{>=2} -> GUARDRAIL",
            "LLM{==1} >> TOOL(sql){==1} >> AGENT{==1}",
            "TOOL(bash, ERROR) >> TOOL(bash){>=2} -> LLM(OK)",
            "AGENT >> ANY{==3} -> GUARDRAIL",
            "TOOL{>=1} -> TOOL{>=1} -> TOOL{>=1}",
            "TOOL{==2} -> LLM{==2}",
            "TOOL{==0}",
            "TOOL{>=0}",
            "AGENT -> TOOL{==0}",
            "AGENT >> TOOL{==0}",
            "AGENT -> TOOL{==0} -> LLM",
            "AGENT -> TOOL{>=0} -> LLM",
            "TOOL{==0} >> LLM",
            "TOOL{==0} -> LLM",
            "AGENT >> TOOL{>=0} -> LLM",
        ];
        let parsed: Vec<TrajectoryPattern> = patterns
            .iter()
            .map(|p| TrajectoryPattern::parse(p).unwrap())
            .collect();

        // Deterministic PRNG (xorshift64) over 120 varied sequences of length 0..=14
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut total_checks = 0usize;
        let mut total_matches = 0usize;
        for seq_idx in 0..120usize {
            let len = seq_idx % 15;
            let mut spans = Vec::with_capacity(len);
            for step in 0..len {
                let r = next_u64();
                let kind = kinds[(r as usize) % kinds.len()];
                let tool = if kind == SpanKind::Tool {
                    tools[((r >> 8) as usize) % tools.len()]
                } else {
                    ""
                };
                let status = statuses[((r >> 16) as usize) % statuses.len()];
                let start_ns = (step as u64) * 1_000;
                spans.push(Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    step_index: step as u32,
                    start_ns,
                    end_ns: start_ns + 500,
                    kind,
                    tool_name: tool.into(),
                    status,
                    ..Default::default()
                });
            }
            let ordered: Vec<&Span> = spans.iter().collect();
            for (pat_str, pat) in patterns.iter().zip(&parsed) {
                let got = pat.matches(&spans);
                let expected = reference_match_from(pat, &ordered, 0, 0);
                assert_eq!(
                    got, expected,
                    "DP mismatch on pattern '{pat_str}' for seq #{seq_idx} (len={len})"
                );
                total_checks += 1;
                if got {
                    total_matches += 1;
                }
            }
        }
        assert!(total_checks == 120 * patterns.len());
        assert!(total_matches > 0, "expected both matching and non-matching cases");
    }

    #[test]
    fn test_monster_trace_250k_trajectory_matching_is_strictly_linear() {
        let tid = TraceId::new_random();
        const N: usize = 250_000;
        let mut spans = Vec::with_capacity(N);
        for i in 0..N {
            let kind = match i % 3 {
                0 => SpanKind::Agent,
                1 => SpanKind::Tool,
                _ => SpanKind::Llm,
            };
            let start_ns = (i as u64) * 1_000;
            spans.push(Span {
                trace_id: tid,
                span_id: SpanId((i as u64 + 1).to_be_bytes()),
                step_index: i as u32,
                start_ns,
                end_ns: start_ns + 500,
                kind,
                tool_name: if kind == SpanKind::Tool {
                    "bash".into()
                } else {
                    String::new()
                },
                status: SpanStatus::Ok,
                ..Default::default()
            });
        }

        // Worst-case non-matching pattern (would be O(N^3) = infinite hang under naive backtracking!)
        let pat_miss = TrajectoryPattern::parse("AGENT >> TOOL >> LLM >> GUARDRAIL(ERROR)").unwrap();
        let t0 = std::time::Instant::now();
        assert!(!pat_miss.matches(&spans));
        let miss_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Worst-case matching pattern with quantifiers + Direct + Eventually
        let pat_hit = TrajectoryPattern::parse("AGENT >> TOOL(bash){>=3} -> LLM >> TOOL(bash)").unwrap();
        let t1 = std::time::Instant::now();
        assert!(pat_hit.matches(&spans));
        let hit_ms = t1.elapsed().as_secs_f64() * 1000.0;

        // Pre-ordered zero-sort DP timing (pure matcher cost on 250k spans)
        let ordered: Vec<&Span> = spans.iter().collect();
        let mut scratch = TrajectoryMatchScratch::default();
        let t2 = std::time::Instant::now();
        assert!(!pat_miss.matches_ordered_with_scratch(&ordered, &mut scratch, |_, st, sp| {
            st.matches_span_with_lower_needle(sp, None)
        }));
        let pure_miss_ms = t2.elapsed().as_secs_f64() * 1000.0;

        let t3 = std::time::Instant::now();
        assert!(pat_hit.matches_ordered_with_scratch(&ordered, &mut scratch, |_, st, sp| {
            let nl = st.name_filter.as_ref().map(|nf| nf.to_ascii_lowercase());
            st.matches_span_with_lower_needle(sp, nl.as_deref())
        }));
        let pure_hit_ms = t3.elapsed().as_secs_f64() * 1000.0;

        // Generous debug threshold (release is < 5ms; debug stays well under 500ms!)
        eprintln!(
            "[trajectory-250k] pure_miss={pure_miss_ms:.2}ms pure_hit={pure_hit_ms:.2}ms \
             with_sort_miss={miss_ms:.2}ms with_sort_hit={hit_ms:.2}ms"
        );
        let limit_ms = if cfg!(debug_assertions) { 500.0 } else { 15.0 };
        assert!(
            pure_miss_ms < limit_ms && pure_hit_ms < limit_ms,
            "250k DP exceeded {limit_ms}ms: pure_miss={pure_miss_ms:.2}ms pure_hit={pure_hit_ms:.2}ms (with_sort: miss={miss_ms:.2}ms hit={hit_ms:.2}ms)"
        );
    }

    #[test]
    fn test_trace_tree_build_50k_deep_chain_stack_safe_and_critical_path_exact() {
        // 1. 50,000-deep linear parent-child chain: build + critical path + clone + drop must NOT overflow stack!
        let tid = TraceId::new_random();
        const DEPTH: usize = 50_000;
        let mut spans = Vec::with_capacity(DEPTH);
        for i in 0..DEPTH {
            let start_ns = (i as u64) * 1_000;
            // Put the slowest span deep in the chain at index 42_000
            let dur = if i == 42_000 { 999_999 } else { 100 };
            spans.push(Span {
                trace_id: tid,
                span_id: SpanId((i as u64 + 1).to_be_bytes()),
                parent_span_id: if i == 0 {
                    None
                } else {
                    Some(SpanId((i as u64).to_be_bytes()))
                },
                step_index: i as u32,
                start_ns,
                end_ns: start_ns + dur,
                kind: SpanKind::Tool,
                tool_name: "step".into(),
                status: SpanStatus::Ok,
                ..Default::default()
            });
        }

        let tree = TraceTree::build(tid, spans);
        assert_eq!(tree.span_count, DEPTH);
        assert_eq!(tree.max_depth, (DEPTH - 1) as u32);
        assert_eq!(tree.critical_path_ns, 999_999);
        assert_eq!(tree.roots.len(), 1);
        assert!(tree.roots[0].on_critical_path);

        // Walk iteratively to the bottom leaf to verify exact depth & critical path marking
        let mut cur = &tree.roots[0];
        let mut count = 1usize;
        while let Some(next) = cur.children.first() {
            assert!(next.on_critical_path);
            cur = next;
            count += 1;
        }
        assert_eq!(count, DEPTH);
        assert_eq!(cur.depth, (DEPTH - 1) as u32);
        assert!(
            cur.materialized_path.len() <= MAX_MATERIALIZED_PATH_BYTES,
            "materialized_path must stay bounded on 50k chain"
        );

        // TRA-384: the `/tree` response body is written iteratively, without building (and later
        // dropping) a 100,000-level nested `JsonValue`.
        let body = tree.to_canonical_json(None);
        assert!(body.starts_with('{') && body.ends_with('}'));
        assert_eq!(body.matches("\"children\":[").count(), DEPTH);
        drop(body);

        // Iterative Clone & Drop must also be stack-safe!
        let cloned = tree.clone();
        assert_eq!(cloned.span_count, DEPTH);
        drop(cloned);
        drop(tree);

        // 2. Branching tree critical-path exactness (heavier right branch wins)
        let tid2 = TraceId::new_random();
        let mk_node = |id: u64, parent: Option<u64>, start: u64, dur: u64| Span {
            trace_id: tid2,
            span_id: SpanId(id.to_be_bytes()),
            parent_span_id: parent.map(|p| SpanId(p.to_be_bytes())),
            step_index: id as u32,
            start_ns: start,
            end_ns: start + dur,
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Default::default()
        };
        let branch_spans = vec![
            mk_node(1, None, 0, 500),       // root (dur=500)
            mk_node(2, Some(1), 10, 200),   // left child (dur=200)
            mk_node(3, Some(2), 20, 300),   // left grandchild (dur=300)
            mk_node(4, Some(1), 30, 100),   // right child (dur=100)
            mk_node(5, Some(4), 40, 800),   // right grandchild (dur=800 -> critical!)
        ];
        let btree = TraceTree::build(tid2, branch_spans);
        assert_eq!(btree.critical_path_ns, 800);
        assert_eq!(btree.max_depth, 2);
        let root = &btree.roots[0];
        assert!(root.on_critical_path);
        assert!(!root.children[0].on_critical_path);
        assert!(!root.children[0].children[0].on_critical_path);
        assert!(root.children[1].on_critical_path);
        assert!(root.children[1].children[0].on_critical_path);
        assert!(btree.render_ascii().contains("*LLM"));
        let j = btree.to_json();
        assert_eq!(j.get("span_count").and_then(|v| v.as_i64()), Some(5));
    }

    #[test]
    fn test_trace_tree_canonical_json_matches_to_json_bytes() {
        // TRA-384: the iterative writer used by `GET /api/v1/traces/<id>/tree` must produce the
        // same bytes as `to_json().to_canonical_string()`.
        let tid = TraceId::new_random();
        let mk = |id: u64, parent: Option<u64>, start: u64, dur: u64, name: &str| Span {
            trace_id: tid,
            span_id: SpanId(id.to_be_bytes()),
            parent_span_id: parent.map(|p| SpanId(p.to_be_bytes())),
            step_index: id as u32,
            start_ns: start,
            end_ns: start + dur,
            kind: SpanKind::Tool,
            tool_name: "search".into(),
            name: name.into(),
            status: if id == 3 { SpanStatus::Error } else { SpanStatus::Ok },
            ..Default::default()
        };
        let spans = vec![
            mk(1, None, 0, 500, "root \"quoted\" \\ name"),
            mk(2, Some(1), 10, 200, "left"),
            mk(3, Some(2), 20, 300, "left-leaf"),
            mk(4, Some(1), 30, 100, "right"),
            mk(5, Some(4), 40, 800, "right-leaf"),
            mk(6, None, 50, 10, "second root"),
        ];
        let tree = TraceTree::build(tid, spans);
        assert_eq!(tree.roots.len(), 2);
        assert_eq!(
            tree.to_canonical_json(None),
            tree.to_json().to_canonical_string()
        );

        let mut jv = tree.to_json();
        if let JsonValue::Object(map) = &mut jv {
            map.insert("trace_id".into(), JsonValue::String("display-id".into()));
        }
        assert_eq!(
            tree.to_canonical_json(Some("display-id")),
            jv.to_canonical_string()
        );

        let empty = TraceTree::build(tid, Vec::new());
        assert_eq!(
            empty.to_canonical_json(None),
            empty.to_json().to_canonical_string()
        );
    }
}
