//! Sub-Millisecond Streaming Continuous Alerts & Live Guardrail Engine (`CREATE CONTINUOUS ALERT`).
//!
//! Designed to execute inline on TrajectDB's 16-stripe ingest hot path in **`< 50 µs` per event**
//! (typically `< 1–3 µs` across 10 active rules and `~0 ns` when a tenant has zero rules) with:
//! - **Zero blocking I/O on the ingest thread**: webhooks and custom sinks dispatch asynchronously
//!   through bounded `4096`-slot worker queues; SSE subscribers receive via non-blocking bounded
//!   channels so slow consumers NEVER stall ingest.
//! - **7 Streaming Rule Engines**:
//!   1. `CusumDrift` — online Page's two-sided CUSUM for instantaneous latency/cost/accuracy/reward shift detection.
//!   2. `StreamingPsi` — online Population Stability Index over an O(1)-update ring histogram vs baseline buckets.
//!   3. `RollingMadOutlier` — bounded sorted-ring sliding Median & exact O(N/2) two-pointer MAD (`|x - median| > z * 1.4826 * MAD`).
//!   4. `PiiSecretLeak` — fast zero-allocation single-pass 6-class PII/secret scanner (`ApiKey`, `Email`, `Ssn`, Luhn-verified `CreditCard`, `Jwt`, `PrivateKey`) with automatic alert redaction.
//!   5. `KvCacheCliff` — prefix-cache hit-rate cliff detection (`hit_ratio < threshold` for `>= min_consecutive` turns) per session or globally.
//!   6. `SafetyTrigger` — autonomous driving / robotics / voice safety triggers (`ttc_s`, `human_disengagement`, `barge_in_latency_ms`, rolling `error_rate`).
//!   7. `MetricThreshold` — generic streaming `<`, `<=`, `>`, `>=` threshold with optional consecutive-breach hysteresis.
//! - **Strict Multi-Tenant Isolation & SSRF Hardening**:
//!   - Rules ONLY evaluate events matching their `tenant_id` (wildcard `"*"` requires explicit `is_global_superuser = true`).
//!   - Webhook URLs enforce strict SSRF validation rejecting private/loopback/link-local/metadata IPs
//!     (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`,
//!     `fe80::/10`, IPv4-mapped IPv6, obfuscated hex/octal/integer IPv4, non-`http(s)://` schemes) both at
//!     rule registration AND post-DNS resolution at connect time (DNS-rebinding defense).
//! - **Persistent Atomic Catalog**: saves rules atomically to `alerts/rules.json` or KMS-encrypted
//!   `alerts/rules.tae2` when `KeyRing` has a master key!

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::tls::TlsClientConfig;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::model::span::{Span, SpanStatus};

/// Maximum alert history entries retained in memory per `StreamingAlertEngine`.
pub const MAX_ALERT_HISTORY: usize = 10_000;
/// Default bounded async queue depth for background webhook & custom sink dispatchers.
pub const DEFAULT_WEBHOOK_QUEUE_CAPACITY: usize = 4_096;
/// Default bounded per-subscriber channel depth for live SSE `/api/v1/alerts/stream`.
pub const DEFAULT_SSE_SUBSCRIBER_CAPACITY: usize = 1_024;
/// Hard cap on concurrent SSE subscribers in [`SseAlertHub`] (RT4-P1-5 DoS guard).
pub const MAX_SSE_SUBSCRIBERS: usize = 256;
/// Default bounded ring depth for MCP JSON-RPC alert notifications.
pub const DEFAULT_MCP_QUEUE_CAPACITY: usize = 1_024;
/// Maximum rules allowed per engine instance (prevents memory exhaustion).
pub const MAX_RULES_PER_ENGINE: usize = 4_096;
/// Maximum sliding window length for `RollingMadOutlier`.
pub const MAX_STREAMING_MAD_WINDOW: usize = 4_096;
/// Maximum rolling histogram window for `StreamingPsi`.
pub const MAX_STREAMING_PSI_WINDOW: usize = 65_536;
/// Maximum histogram bins for `StreamingPsi`.
pub const MAX_STREAMING_PSI_BINS: usize = 256;
/// Maximum rolling window length for `SafetyTriggerKind::RollingErrorRate`.
pub const MAX_ERROR_RATE_WINDOW: usize = 65_536;
/// Maximum per-session consecutive-miss trackers kept per `KvCacheCliff` rule.
const MAX_KV_TRACKED_SESSIONS: usize = 4_096;
/// Wildcard tenant scope reserved exclusively for explicit superuser global rules.
pub const GLOBAL_TENANT_SCOPE: &str = "*";
/// Domain-separated AAD binding KMS-encrypted `alerts/rules.tae2` catalogs.
const ALERTS_CATALOG_AAD: &[u8] = b"trajectdb-streaming-alerts-catalog-v1";
/// Consistency factor scaling MAD to Gaussian standard deviation (`1 / Phi^{-1}(0.75)`).
const MAD_NORMAL_SCALE: f64 = 1.4826;
/// Probability floor used by PSI to avoid `ln(0)` or division by zero.
const PSI_EPSILON: f64 = 1e-6;

// ============================================================================
// Core Enums: Severity, ComparisonOp, PiiClass, SafetyTriggerKind
// ============================================================================

/// Alert severity tier for routing and SLO escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertSeverity::Info => "INFO",
            AlertSeverity::Warning => "WARNING",
            AlertSeverity::Critical => "CRITICAL",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "INFO" | "LOW" => Ok(AlertSeverity::Info),
            "WARNING" | "WARN" | "MEDIUM" => Ok(AlertSeverity::Warning),
            "CRITICAL" | "CRIT" | "HIGH" | "ERROR" => Ok(AlertSeverity::Critical),
            other => Err(DbError::InvalidArgument(format!(
                "invalid alert severity '{other}' (expected INFO, WARNING, or CRITICAL)"
            ))),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().into())
    }
}

/// Comparison operator for [`AlertCondition::MetricThreshold`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComparisonOp {
    Lt,
    Le,
    Gt,
    Ge,
}

impl ComparisonOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            ComparisonOp::Lt => "<",
            ComparisonOp::Le => "<=",
            ComparisonOp::Gt => ">",
            ComparisonOp::Ge => ">=",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "<" | "LT" => Ok(ComparisonOp::Lt),
            "<=" | "LE" | "LTE" => Ok(ComparisonOp::Le),
            ">" | "GT" => Ok(ComparisonOp::Gt),
            ">=" | "GE" | "GTE" => Ok(ComparisonOp::Ge),
            other => Err(DbError::InvalidArgument(format!(
                "invalid comparison operator '{other}' (expected <, <=, >, >=)"
            ))),
        }
    }

    #[inline]
    pub fn matches(self, value: f64, threshold: f64) -> bool {
        if !value.is_finite() || !threshold.is_finite() {
            return false;
        }
        match self {
            ComparisonOp::Lt => value < threshold,
            ComparisonOp::Le => value <= threshold,
            ComparisonOp::Gt => value > threshold,
            ComparisonOp::Ge => value >= threshold,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().into())
    }
}

/// 6-class production PII & secret detection categories for [`AlertCondition::PiiSecretLeak`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PiiClass {
    ApiKey,
    Email,
    Ssn,
    CreditCard,
    Jwt,
    PrivateKey,
}

impl PiiClass {
    pub const ALL: [PiiClass; 6] = [
        PiiClass::ApiKey,
        PiiClass::Email,
        PiiClass::Ssn,
        PiiClass::CreditCard,
        PiiClass::Jwt,
        PiiClass::PrivateKey,
    ];

    pub const ALL_MASK: u8 = 0b0011_1111;

    #[inline]
    pub const fn bit(self) -> u8 {
        match self {
            PiiClass::ApiKey => 1 << 0,
            PiiClass::Email => 1 << 1,
            PiiClass::Ssn => 1 << 2,
            PiiClass::CreditCard => 1 << 3,
            PiiClass::Jwt => 1 << 4,
            PiiClass::PrivateKey => 1 << 5,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PiiClass::ApiKey => "API_KEY",
            PiiClass::Email => "EMAIL",
            PiiClass::Ssn => "SSN",
            PiiClass::CreditCard => "CREDIT_CARD",
            PiiClass::Jwt => "JWT",
            PiiClass::PrivateKey => "PRIVATE_KEY",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "API_KEY" | "APIKEY" | "SECRET" => Ok(PiiClass::ApiKey),
            "EMAIL" | "EMAIL_ADDRESS" => Ok(PiiClass::Email),
            "SSN" | "US_SSN" => Ok(PiiClass::Ssn),
            "CREDIT_CARD" | "CREDITCARD" | "PAN" | "CC" => Ok(PiiClass::CreditCard),
            "JWT" | "JSON_WEB_TOKEN" => Ok(PiiClass::Jwt),
            "PRIVATE_KEY" | "PRIVATEKEY" | "PEM_PRIVATE_KEY" => Ok(PiiClass::PrivateKey),
            other => Err(DbError::InvalidArgument(format!(
                "invalid PII class '{other}' (expected API_KEY, EMAIL, SSN, CREDIT_CARD, JWT, PRIVATE_KEY)"
            ))),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::String(self.as_str().into())
    }
}

/// Zero-allocation result of [`scan_pii_zero_alloc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PiiScanResult {
    /// Bitmask of matched [`PiiClass`] bits.
    pub matched_mask: u8,
    /// Byte offset of the earliest match in the scanned payload (for redacted diagnostics).
    pub first_match_offset: Option<usize>,
}

impl PiiScanResult {
    #[inline]
    pub fn any_match(self) -> bool {
        self.matched_mask != 0
    }

    #[inline]
    pub fn contains(self, class: PiiClass) -> bool {
        (self.matched_mask & class.bit()) != 0
    }

    pub fn matched_classes(self) -> Vec<PiiClass> {
        let mut out = Vec::new();
        for cls in PiiClass::ALL {
            if self.contains(cls) {
                out.push(cls);
            }
        }
        out
    }
}

/// Autonomous driving, robotics, and real-time voice safety guardrail triggers.
#[derive(Debug, Clone, PartialEq)]
pub enum SafetyTriggerKind {
    /// Fires when Time-To-Collision (`ttc_s`) falls strictly below `min_ttc_s`.
    TimeToCollision { min_ttc_s: f64 },
    /// Fires immediately when a human takeover / disengagement occurs (`human_disengagement == true`).
    HumanDisengagement,
    /// Fires when voice agent barge-in latency (`barge_in_latency_ms`) exceeds `max_ms`.
    BargeInLatency { max_ms: f64 },
    /// Fires when rolling error fraction over the last `window_size` events exceeds `max_error_rate`.
    RollingErrorRate {
        max_error_rate: f64,
        window_size: usize,
        min_samples: usize,
    },
}

impl SafetyTriggerKind {
    pub fn kind_name(&self) -> &'static str {
        match self {
            SafetyTriggerKind::TimeToCollision { .. } => "TIME_TO_COLLISION",
            SafetyTriggerKind::HumanDisengagement => "HUMAN_DISENGAGEMENT",
            SafetyTriggerKind::BargeInLatency { .. } => "BARGE_IN_LATENCY",
            SafetyTriggerKind::RollingErrorRate { .. } => "ROLLING_ERROR_RATE",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            SafetyTriggerKind::TimeToCollision { min_ttc_s } => {
                if !min_ttc_s.is_finite() || *min_ttc_s <= 0.0 {
                    return Err(DbError::InvalidArgument(
                        "SafetyTrigger::TimeToCollision min_ttc_s must be finite and > 0".into(),
                    ));
                }
            }
            SafetyTriggerKind::HumanDisengagement => {}
            SafetyTriggerKind::BargeInLatency { max_ms } => {
                if !max_ms.is_finite() || *max_ms < 0.0 {
                    return Err(DbError::InvalidArgument(
                        "SafetyTrigger::BargeInLatency max_ms must be finite and >= 0".into(),
                    ));
                }
            }
            SafetyTriggerKind::RollingErrorRate {
                max_error_rate,
                window_size,
                min_samples,
            } => {
                if !max_error_rate.is_finite() || !(0.0..=1.0).contains(max_error_rate) {
                    return Err(DbError::InvalidArgument(
                        "SafetyTrigger::RollingErrorRate max_error_rate must be in [0.0, 1.0]"
                            .into(),
                    ));
                }
                if *window_size == 0 || *window_size > MAX_ERROR_RATE_WINDOW {
                    return Err(DbError::InvalidArgument(format!(
                        "SafetyTrigger::RollingErrorRate window_size must be in 1..={MAX_ERROR_RATE_WINDOW}"
                    )));
                }
                if *min_samples > *window_size {
                    return Err(DbError::InvalidArgument(
                        "SafetyTrigger::RollingErrorRate min_samples cannot exceed window_size"
                            .into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("trigger".into(), JsonValue::String(self.kind_name().into()));
        match self {
            SafetyTriggerKind::TimeToCollision { min_ttc_s } => {
                m.insert("min_ttc_s".into(), JsonValue::Float(*min_ttc_s));
            }
            SafetyTriggerKind::HumanDisengagement => {}
            SafetyTriggerKind::BargeInLatency { max_ms } => {
                m.insert("max_ms".into(), JsonValue::Float(*max_ms));
            }
            SafetyTriggerKind::RollingErrorRate {
                max_error_rate,
                window_size,
                min_samples,
            } => {
                m.insert("max_error_rate".into(), JsonValue::Float(*max_error_rate));
                m.insert("window_size".into(), JsonValue::Int(*window_size as i64));
                m.insert("min_samples".into(), JsonValue::Int(*min_samples as i64));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let trig = v
            .get("trigger")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("safety trigger missing 'trigger'".into()))?;
        let parsed = match trig.trim().to_ascii_uppercase().as_str() {
            "TIME_TO_COLLISION" | "TTC" => SafetyTriggerKind::TimeToCollision {
                min_ttc_s: v
                    .get("min_ttc_s")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| DbError::InvalidArgument("TTC trigger missing min_ttc_s".into()))?,
            },
            "HUMAN_DISENGAGEMENT" | "DISENGAGEMENT" => SafetyTriggerKind::HumanDisengagement,
            "BARGE_IN_LATENCY" | "BARGE_IN" => SafetyTriggerKind::BargeInLatency {
                max_ms: v
                    .get("max_ms")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("barge-in trigger missing max_ms".into())
                    })?,
            },
            "ROLLING_ERROR_RATE" | "ERROR_RATE" => {
                let max_error_rate = v
                    .get("max_error_rate")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| {
                        DbError::InvalidArgument(
                            "rolling error rate trigger missing max_error_rate".into(),
                        )
                    })?;
                let window_size = v
                    .get("window_size")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| {
                        DbError::InvalidArgument(
                            "rolling error rate trigger missing window_size".into(),
                        )
                    })? as usize;
                let min_samples = v
                    .get("min_samples")
                    .and_then(|x| x.as_u64())
                    .map(|x| x as usize)
                    .unwrap_or(window_size.min(10));
                SafetyTriggerKind::RollingErrorRate {
                    max_error_rate,
                    window_size,
                    min_samples,
                }
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported safety trigger '{other}'"
                )));
            }
        };
        parsed.validate()?;
        Ok(parsed)
    }
}

// ============================================================================
// AlertCondition (7 Production Rule Types)
// ============================================================================

/// Declarative streaming detection condition evaluated inline per telemetry event.
#[derive(Debug, Clone, PartialEq)]
pub enum AlertCondition {
    /// Online Page's two-sided CUSUM detecting persistent upward or downward mean shifts:
    /// `S_hi = max(0, S_hi + (x - target_mean) - slack_k)`,
    /// `S_lo = max(0, S_lo + (target_mean - x) - slack_k)`.
    /// Fires when `S_hi >= threshold_h` or `S_lo >= threshold_h`.
    CusumDrift {
        target_mean: f64,
        slack_k: f64,
        threshold_h: f64,
        reset_on_fire: bool,
    },
    /// Online Population Stability Index (PSI) comparing a rolling window histogram of `window_size`
    /// recent samples against baseline bucket probabilities. Fires when `PSI >= psi_threshold`.
    StreamingPsi {
        bin_edges: Vec<f64>,
        baseline_probs: Vec<f64>,
        window_size: usize,
        min_samples: usize,
        psi_threshold: f64,
    },
    /// Bounded sliding-window Median & MAD outlier detector:
    /// fires when `|x - median| > z_sigma * 1.4826 * max(MAD, min_mad)`.
    RollingMadOutlier {
        window_size: usize,
        z_sigma: f64,
        min_samples: usize,
        min_mad: f64,
    },
    /// Zero-allocation 6-class PII & production secret leak detector (`ApiKey`, `Email`, `Ssn`,
    /// Luhn-verified `CreditCard`, `Jwt`, `PrivateKey`). Empty `classes` enables all 6 classes.
    PiiSecretLeak { classes: Vec<PiiClass> },
    /// LLM prefix KV-cache cliff detector: fires when `hit_ratio < min_hit_ratio` for
    /// `>= min_consecutive` consecutive turns (tracked per `session_id` or globally).
    KvCacheCliff {
        min_hit_ratio: f64,
        min_consecutive: u32,
        min_prompt_tokens: u64,
    },
    /// Autonomous driving, robotics, and voice agent safety threshold trigger.
    SafetyTrigger(SafetyTriggerKind),
    /// Generic streaming numeric comparison (`<`, `<=`, `>`, `>=`) with optional hysteresis.
    MetricThreshold {
        op: ComparisonOp,
        threshold: f64,
        consecutive_breaches: u32,
    },
}

impl AlertCondition {
    /// Construct a [`AlertCondition::StreamingPsi`] directly from a slice of baseline samples
    /// by computing empirical quantile bucket edges and baseline bin probabilities.
    pub fn streaming_psi_from_baseline(
        baseline_samples: &[f64],
        num_bins: usize,
        window_size: usize,
        psi_threshold: f64,
    ) -> Result<Self> {
        if !(2..=MAX_STREAMING_PSI_BINS).contains(&num_bins) {
            return Err(DbError::InvalidArgument(format!(
                "StreamingPsi num_bins must be in 2..={MAX_STREAMING_PSI_BINS}"
            )));
        }
        let mut finite: Vec<f64> = baseline_samples
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .collect();
        if finite.len() < num_bins {
            return Err(DbError::InvalidArgument(format!(
                "StreamingPsi baseline requires at least {num_bins} finite samples, got {}",
                finite.len()
            )));
        }
        finite.sort_by(f64::total_cmp);
        let n = finite.len();
        let mut bin_edges = Vec::with_capacity(num_bins - 1);
        for b in 1..num_bins {
            let idx = (b * n) / num_bins;
            let edge = finite[idx.min(n - 1)];
            if bin_edges.last().is_none_or(|&prev| edge > prev) {
                bin_edges.push(edge);
            }
        }
        if bin_edges.is_empty() {
            return Err(DbError::InvalidArgument(
                "StreamingPsi baseline samples are all identical; cannot build quantile bins".into(),
            ));
        }
        let actual_bins = bin_edges.len() + 1;
        let mut counts = vec![0usize; actual_bins];
        for &v in &finite {
            let b = bin_edges.partition_point(|&e| e <= v);
            counts[b] += 1;
        }
        let baseline_probs: Vec<f64> = counts.iter().map(|&c| c as f64 / n as f64).collect();
        let cond = AlertCondition::StreamingPsi {
            bin_edges,
            baseline_probs,
            window_size,
            min_samples: window_size,
            psi_threshold,
        };
        cond.validate()?;
        Ok(cond)
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            AlertCondition::CusumDrift { .. } => "CUSUM_DRIFT",
            AlertCondition::StreamingPsi { .. } => "STREAMING_PSI",
            AlertCondition::RollingMadOutlier { .. } => "ROLLING_MAD_OUTLIER",
            AlertCondition::PiiSecretLeak { .. } => "PII_SECRET_LEAK",
            AlertCondition::KvCacheCliff { .. } => "KV_CACHE_CLIFF",
            AlertCondition::SafetyTrigger(_) => "SAFETY_TRIGGER",
            AlertCondition::MetricThreshold { .. } => "METRIC_THRESHOLD",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            AlertCondition::CusumDrift {
                target_mean,
                slack_k,
                threshold_h,
                ..
            } => {
                if !target_mean.is_finite() {
                    return Err(DbError::InvalidArgument(
                        "CusumDrift target_mean must be finite".into(),
                    ));
                }
                if !slack_k.is_finite() || *slack_k < 0.0 {
                    return Err(DbError::InvalidArgument(
                        "CusumDrift slack_k must be finite and >= 0".into(),
                    ));
                }
                if !threshold_h.is_finite() || *threshold_h <= 0.0 {
                    return Err(DbError::InvalidArgument(
                        "CusumDrift threshold_h must be finite and > 0".into(),
                    ));
                }
            }
            AlertCondition::StreamingPsi {
                bin_edges,
                baseline_probs,
                window_size,
                min_samples,
                psi_threshold,
            } => {
                if bin_edges.is_empty() || bin_edges.len() >= MAX_STREAMING_PSI_BINS {
                    return Err(DbError::InvalidArgument(format!(
                        "StreamingPsi bin_edges length must be in 1..{}",
                        MAX_STREAMING_PSI_BINS
                    )));
                }
                for w in bin_edges.windows(2) {
                    if !w[0].is_finite() || !w[1].is_finite() || w[0] >= w[1] {
                        return Err(DbError::InvalidArgument(
                            "StreamingPsi bin_edges must be finite and strictly increasing".into(),
                        ));
                    }
                }
                if !bin_edges[0].is_finite() {
                    return Err(DbError::InvalidArgument(
                        "StreamingPsi bin_edges must be finite".into(),
                    ));
                }
                if baseline_probs.len() != bin_edges.len() + 1 {
                    return Err(DbError::InvalidArgument(format!(
                        "StreamingPsi baseline_probs length ({}) must equal bin_edges.len() + 1 ({})",
                        baseline_probs.len(),
                        bin_edges.len() + 1
                    )));
                }
                let mut sum = 0.0;
                for &p in baseline_probs {
                    if !p.is_finite() || p < 0.0 {
                        return Err(DbError::InvalidArgument(
                            "StreamingPsi baseline_probs entries must be finite and >= 0".into(),
                        ));
                    }
                    sum += p;
                }
                if !sum.is_finite() || sum <= 0.0 {
                    return Err(DbError::InvalidArgument(
                        "StreamingPsi baseline_probs sum must be finite and > 0".into(),
                    ));
                }
                if *window_size < 2 || *window_size > MAX_STREAMING_PSI_WINDOW {
                    return Err(DbError::InvalidArgument(format!(
                        "StreamingPsi window_size must be in 2..={MAX_STREAMING_PSI_WINDOW}"
                    )));
                }
                if *min_samples > *window_size {
                    return Err(DbError::InvalidArgument(
                        "StreamingPsi min_samples cannot exceed window_size".into(),
                    ));
                }
                if !psi_threshold.is_finite() || *psi_threshold <= 0.0 {
                    return Err(DbError::InvalidArgument(
                        "StreamingPsi psi_threshold must be finite and > 0".into(),
                    ));
                }
            }
            AlertCondition::RollingMadOutlier {
                window_size,
                z_sigma,
                min_samples,
                min_mad,
            } => {
                if *window_size < 3 || *window_size > MAX_STREAMING_MAD_WINDOW {
                    return Err(DbError::InvalidArgument(format!(
                        "RollingMadOutlier window_size must be in 3..={MAX_STREAMING_MAD_WINDOW}"
                    )));
                }
                if !z_sigma.is_finite() || *z_sigma <= 0.0 {
                    return Err(DbError::InvalidArgument(
                        "RollingMadOutlier z_sigma must be finite and > 0".into(),
                    ));
                }
                if *min_samples > *window_size {
                    return Err(DbError::InvalidArgument(
                        "RollingMadOutlier min_samples cannot exceed window_size".into(),
                    ));
                }
                if !min_mad.is_finite() || *min_mad < 0.0 {
                    return Err(DbError::InvalidArgument(
                        "RollingMadOutlier min_mad must be finite and >= 0".into(),
                    ));
                }
            }
            AlertCondition::PiiSecretLeak { .. } => {}
            AlertCondition::KvCacheCliff {
                min_hit_ratio,
                min_consecutive,
                ..
            } => {
                if !min_hit_ratio.is_finite() || *min_hit_ratio <= 0.0 || *min_hit_ratio > 1.0 {
                    return Err(DbError::InvalidArgument(
                        "KvCacheCliff min_hit_ratio must be in (0.0, 1.0]".into(),
                    ));
                }
                if *min_consecutive == 0 {
                    return Err(DbError::InvalidArgument(
                        "KvCacheCliff min_consecutive must be >= 1".into(),
                    ));
                }
            }
            AlertCondition::SafetyTrigger(kind) => kind.validate()?,
            AlertCondition::MetricThreshold {
                threshold,
                consecutive_breaches,
                ..
            } => {
                if !threshold.is_finite() {
                    return Err(DbError::InvalidArgument(
                        "MetricThreshold threshold must be finite".into(),
                    ));
                }
                if *consecutive_breaches == 0 {
                    return Err(DbError::InvalidArgument(
                        "MetricThreshold consecutive_breaches must be >= 1".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".into(), JsonValue::String(self.kind_name().into()));
        match self {
            AlertCondition::CusumDrift {
                target_mean,
                slack_k,
                threshold_h,
                reset_on_fire,
            } => {
                m.insert("target_mean".into(), JsonValue::Float(*target_mean));
                m.insert("slack_k".into(), JsonValue::Float(*slack_k));
                m.insert("threshold_h".into(), JsonValue::Float(*threshold_h));
                m.insert("reset_on_fire".into(), JsonValue::Bool(*reset_on_fire));
            }
            AlertCondition::StreamingPsi {
                bin_edges,
                baseline_probs,
                window_size,
                min_samples,
                psi_threshold,
            } => {
                m.insert(
                    "bin_edges".into(),
                    JsonValue::Array(bin_edges.iter().map(|&v| JsonValue::Float(v)).collect()),
                );
                m.insert(
                    "baseline_probs".into(),
                    JsonValue::Array(
                        baseline_probs
                            .iter()
                            .map(|&v| JsonValue::Float(v))
                            .collect(),
                    ),
                );
                m.insert("window_size".into(), JsonValue::Int(*window_size as i64));
                m.insert("min_samples".into(), JsonValue::Int(*min_samples as i64));
                m.insert("psi_threshold".into(), JsonValue::Float(*psi_threshold));
            }
            AlertCondition::RollingMadOutlier {
                window_size,
                z_sigma,
                min_samples,
                min_mad,
            } => {
                m.insert("window_size".into(), JsonValue::Int(*window_size as i64));
                m.insert("z_sigma".into(), JsonValue::Float(*z_sigma));
                m.insert("min_samples".into(), JsonValue::Int(*min_samples as i64));
                m.insert("min_mad".into(), JsonValue::Float(*min_mad));
            }
            AlertCondition::PiiSecretLeak { classes } => {
                m.insert(
                    "classes".into(),
                    JsonValue::Array(classes.iter().map(PiiClass::to_json).collect()),
                );
            }
            AlertCondition::KvCacheCliff {
                min_hit_ratio,
                min_consecutive,
                min_prompt_tokens,
            } => {
                m.insert("min_hit_ratio".into(), JsonValue::Float(*min_hit_ratio));
                m.insert(
                    "min_consecutive".into(),
                    JsonValue::Int(*min_consecutive as i64),
                );
                m.insert(
                    "min_prompt_tokens".into(),
                    JsonValue::Int(*min_prompt_tokens as i64),
                );
            }
            AlertCondition::SafetyTrigger(kind) => {
                m.insert("safety".into(), kind.to_json());
            }
            AlertCondition::MetricThreshold {
                op,
                threshold,
                consecutive_breaches,
            } => {
                m.insert("op".into(), op.to_json());
                m.insert("threshold".into(), JsonValue::Float(*threshold));
                m.insert(
                    "consecutive_breaches".into(),
                    JsonValue::Int(*consecutive_breaches as i64),
                );
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("alert condition missing 'kind'".into()))?;
        let cond = match kind.trim().to_ascii_uppercase().as_str() {
            "CUSUM_DRIFT" | "CUSUM" => AlertCondition::CusumDrift {
                target_mean: v
                    .get("target_mean")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| DbError::InvalidArgument("CUSUM missing target_mean".into()))?,
                slack_k: v
                    .get("slack_k")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| DbError::InvalidArgument("CUSUM missing slack_k".into()))?,
                threshold_h: v
                    .get("threshold_h")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| DbError::InvalidArgument("CUSUM missing threshold_h".into()))?,
                reset_on_fire: v
                    .get("reset_on_fire")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(true),
            },
            "STREAMING_PSI" | "PSI" => {
                let edges_arr = v
                    .get("bin_edges")
                    .and_then(|x| x.as_array())
                    .ok_or_else(|| DbError::InvalidArgument("PSI missing bin_edges".into()))?;
                let mut bin_edges = Vec::with_capacity(edges_arr.len());
                for item in edges_arr {
                    bin_edges.push(
                        item.as_f64()
                            .ok_or_else(|| DbError::InvalidArgument("PSI bin_edge must be f64".into()))?,
                    );
                }
                let probs_arr = v
                    .get("baseline_probs")
                    .and_then(|x| x.as_array())
                    .ok_or_else(|| DbError::InvalidArgument("PSI missing baseline_probs".into()))?;
                let mut baseline_probs = Vec::with_capacity(probs_arr.len());
                for item in probs_arr {
                    baseline_probs.push(item.as_f64().ok_or_else(|| {
                        DbError::InvalidArgument("PSI baseline_prob must be f64".into())
                    })?);
                }
                let window_size = v
                    .get("window_size")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("PSI missing window_size".into()))?
                    as usize;
                let min_samples = v
                    .get("min_samples")
                    .and_then(|x| x.as_u64())
                    .map(|x| x as usize)
                    .unwrap_or(window_size);
                let psi_threshold = v
                    .get("psi_threshold")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| DbError::InvalidArgument("PSI missing psi_threshold".into()))?;
                AlertCondition::StreamingPsi {
                    bin_edges,
                    baseline_probs,
                    window_size,
                    min_samples,
                    psi_threshold,
                }
            }
            "ROLLING_MAD_OUTLIER" | "MAD" | "ROLLING_MAD" => {
                let window_size = v
                    .get("window_size")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("MAD missing window_size".into()))?
                    as usize;
                let z_sigma = v
                    .get("z_sigma")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| DbError::InvalidArgument("MAD missing z_sigma".into()))?;
                let min_samples = v
                    .get("min_samples")
                    .and_then(|x| x.as_u64())
                    .map(|x| x as usize)
                    .unwrap_or((window_size / 2).max(3));
                let min_mad = v
                    .get("min_mad")
                    .and_then(|x| x.as_f64())
                    .unwrap_or(1e-9);
                AlertCondition::RollingMadOutlier {
                    window_size,
                    z_sigma,
                    min_samples,
                    min_mad,
                }
            }
            "PII_SECRET_LEAK" | "PII" => {
                let mut classes = Vec::new();
                if let Some(arr) = v.get("classes").and_then(|x| x.as_array()) {
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            DbError::InvalidArgument("PII class must be string".into())
                        })?;
                        classes.push(PiiClass::parse(s)?);
                    }
                }
                AlertCondition::PiiSecretLeak { classes }
            }
            "KV_CACHE_CLIFF" | "KV_CACHE" => AlertCondition::KvCacheCliff {
                min_hit_ratio: v
                    .get("min_hit_ratio")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("KvCacheCliff missing min_hit_ratio".into())
                    })?,
                min_consecutive: match v.get("min_consecutive") {
                    None | Some(JsonValue::Null) => 3,
                    Some(x) => {
                        let raw = x.as_u64().ok_or_else(|| {
                            DbError::InvalidArgument(
                                "KvCacheCliff min_consecutive must be a non-negative integer"
                                    .into(),
                            )
                        })?;
                        u32::try_from(raw).map_err(|_| {
                            DbError::InvalidArgument(
                                "KvCacheCliff min_consecutive exceeds u32::MAX".into(),
                            )
                        })?
                    }
                },
                min_prompt_tokens: v
                    .get("min_prompt_tokens")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(0),
            },
            "SAFETY_TRIGGER" | "SAFETY" => {
                let safety_val = v.get("safety").unwrap_or(v);
                AlertCondition::SafetyTrigger(SafetyTriggerKind::from_json(safety_val)?)
            }
            "METRIC_THRESHOLD" | "THRESHOLD" => {
                let op_s = v
                    .get("op")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("MetricThreshold missing op".into()))?;
                let threshold = v
                    .get("threshold")
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("MetricThreshold missing threshold".into())
                    })?;
                let consecutive_breaches = match v.get("consecutive_breaches") {
                    None | Some(JsonValue::Null) => 1,
                    Some(x) => {
                        let raw = x.as_u64().ok_or_else(|| {
                            DbError::InvalidArgument(
                                "MetricThreshold consecutive_breaches must be a non-negative integer"
                                    .into(),
                            )
                        })?;
                        u32::try_from(raw).map_err(|_| {
                            DbError::InvalidArgument(
                                "MetricThreshold consecutive_breaches exceeds u32::MAX".into(),
                            )
                        })?
                    }
                };
                AlertCondition::MetricThreshold {
                    op: ComparisonOp::parse(op_s)?,
                    threshold,
                    consecutive_breaches,
                }
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported alert condition kind '{other}'"
                )));
            }
        };
        cond.validate()?;
        Ok(cond)
    }
}

// ============================================================================
// Sink Configuration & Strict SSRF Validation
// ============================================================================

/// Delivery destination configured on an [`AlertRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertSinkConfig {
    /// Retain in the engine's bounded in-memory alert history ring only.
    InMemoryRing,
    /// Broadcast to connected live SSE subscribers (`/api/v1/alerts/stream`).
    SseBroadcast,
    /// Asynchronous HTTP/HTTPS POST webhook dispatched from a non-blocking background queue
    /// with strict SSRF protection.
    Webhook { url: String },
    /// Enqueue as a JSON-RPC 2.0 MCP notification (`notifications/trajectdb/alert`).
    McpNotification,
}

impl AlertSinkConfig {
    pub fn kind_name(&self) -> &'static str {
        match self {
            AlertSinkConfig::InMemoryRing => "IN_MEMORY_RING",
            AlertSinkConfig::SseBroadcast => "SSE_BROADCAST",
            AlertSinkConfig::Webhook { .. } => "WEBHOOK",
            AlertSinkConfig::McpNotification => "MCP_NOTIFICATION",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("type".into(), JsonValue::String(self.kind_name().into()));
        if let AlertSinkConfig::Webhook { url } = self {
            m.insert("url".into(), JsonValue::String(url.clone()));
        }
        JsonValue::Object(m)
    }

    /// Serialize sink configuration redacting sensitive webhook path/query tokens to
    /// `scheme://host/***REDACTED***` for non-admin inspection (RT4-P1-3).
    pub fn to_json_redacted(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("type".into(), JsonValue::String(self.kind_name().into()));
        if let AlertSinkConfig::Webhook { url } = self {
            m.insert("url".into(), JsonValue::String(redact_webhook_url(url)));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let ty = v
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("IN_MEMORY_RING");
        match ty.trim().to_ascii_uppercase().as_str() {
            "IN_MEMORY_RING" | "MEMORY" | "RING" => Ok(AlertSinkConfig::InMemoryRing),
            "SSE_BROADCAST" | "SSE" => Ok(AlertSinkConfig::SseBroadcast),
            "WEBHOOK" | "HTTP" | "HTTPS" => {
                let url = v
                    .get("url")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("WEBHOOK sink missing 'url'".into()))?
                    .to_string();
                Ok(AlertSinkConfig::Webhook { url })
            }
            "MCP_NOTIFICATION" | "MCP" => Ok(AlertSinkConfig::McpNotification),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported alert sink type '{other}'"
            ))),
        }
    }
}

/// Redact webhook URL path, query string, and userinfo to `scheme://host/***REDACTED***`
/// so secret tokens embedded in Slack/PagerDuty/Discord webhook URLs are never exposed to
/// non-admin callers or audit/query logs (RT4-P1-3).
pub fn redact_webhook_url(url: &str) -> String {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
    {
        ("https", r)
    } else if let Some(r) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    {
        ("http", r)
    } else {
        return "***REDACTED***".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        "***REDACTED***".to_string()
    } else {
        format!("{scheme}://{host_port}/***REDACTED***")
    }
}

/// Security policy governing webhook URL validation and egress SSRF filtering.
#[derive(Debug, Clone, Default)]
pub struct WebhookSecurityPolicy {
    /// When `false` (default in production), rejects ALL private, loopback, link-local,
    /// CGNAT, multicast, and cloud-metadata IPs/hostnames. ONLY set `true` in isolated tests
    /// targeting a local mock HTTP webhook server.
    pub allow_private_loopback_for_tests: bool,
    /// When `true`, rejects plaintext `http://` webhooks and requires `https://`.
    pub require_https: bool,
}

/// Validated, parsed webhook destination ready for safe HTTP/HTTPS dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWebhookUrl {
    pub raw_url: String,
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Returns `true` if an IPv4 address belongs to any private, loopback, link-local,
/// cloud-metadata, CGNAT, documentation, multicast, or reserved range.
#[inline]
pub fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale / cloud internal)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure IMDS 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
    if o[0] >= 224 {
        return true;
    }
    false
}

/// Returns `true` if an IPv6 address is loopback (`::1`), unspecified (`::`), ULA (`fc00::/7`),
/// link-local (`fe80::/10`), multicast (`ff00::/8`), NAT64/IPv4-mapped/IPv4-compatible pointing
/// at a forbidden IPv4 address, or documentation/discard range.
#[inline]
pub fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    let segs = ip.segments();
    // fc00::/7 Unique Local Addresses (ULA)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 Link-local unicast
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fec0::/10 deprecated site-local
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // 100::/64 discard prefix
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // 2001:db8::/32 documentation
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // ::ffff:0:0/96 IPv4-mapped IPv6 (e.g., [::ffff:127.0.0.1], [::ffff:169.254.169.254])
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    // ::0:0/96 deprecated IPv4-compatible IPv6
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(v4);
    }
    // 64:ff9b::/96 NAT64 well-known prefix
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_forbidden_ipv4(v4);
    }
    // ::ffff:0:0:0/96 SIIT IPv4-translated prefix (RFC 2765 / RFC 6052)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return true;
    }
    // 64:ff9b:1::/48 local-use NAT64 prefix (RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 2002::/16 6to4 IPv4-embedded tunnel prefix (RFC 3056 / RFC 7526)
    if segs[0] == 0x2002 {
        return true;
    }
    // 2001:0000::/32 Teredo IPv4-tunneling prefix (RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    false
}

#[inline]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

/// Detect BSD `inet_aton`-style obfuscated numeric IPv4 literals (single decimal integer
/// `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`, shorthand `127.1`) that bypass naive
/// `Ipv4Addr::from_str` checks.
fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = [0u64; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                return None;
            }
            u64::from_str_radix(part, 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()?
        };
        nums[i] = val;
    }
    let addr_u32 = match parts.len() {
        1 => u32::try_from(nums[0]).ok()?,
        2 => {
            if nums[0] > 0xff || nums[1] > 0x00ff_ffff {
                return None;
            }
            ((nums[0] as u32) << 24) | (nums[1] as u32)
        }
        3 => {
            if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff {
                return None;
            }
            ((nums[0] as u32) << 24) | ((nums[1] as u32) << 16) | (nums[2] as u32)
        }
        4 => {
            if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xff || nums[3] > 0xff {
                return None;
            }
            ((nums[0] as u32) << 24)
                | ((nums[1] as u32) << 16)
                | ((nums[2] as u32) << 8)
                | (nums[3] as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr_u32))
}

fn is_forbidden_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "metadata"
        || lower == "instance-data"
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
}

/// Strictly validate a webhook URL against SSRF, scheme confusion, CRLF injection, userinfo
/// smuggling, and private/loopback/link-local/metadata IP ranges.
pub fn validate_webhook_url(url: &str, policy: &WebhookSecurityPolicy) -> Result<ParsedWebhookUrl> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(DbError::InvalidArgument(
            "webhook URL must be 1..=2048 bytes".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b' ')
    {
        return Err(DbError::InvalidArgument(
            "webhook URL contains forbidden whitespace or control characters".into(),
        ));
    }

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("HTTPS://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if policy.require_https {
            return Err(DbError::PermissionDenied(
                "SSRF/TLS policy requires https:// webhook URLs".into(),
            ));
        }
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("HTTP://") {
        if policy.require_https {
            return Err(DbError::PermissionDenied(
                "SSRF/TLS policy requires https:// webhook URLs".into(),
            ));
        }
        (false, r)
    } else {
        return Err(DbError::PermissionDenied(format!(
            "webhook URL scheme rejected (only http:// and https:// allowed): '{trimmed}'"
        )));
    };

    // Split authority and path/query (reject fragments '#' or backslash confusion '\').
    if rest.contains('\\') {
        return Err(DbError::PermissionDenied(
            "webhook URL contains forbidden backslash character".into(),
        ));
    }
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match without_frag.find(['/', '?']) {
        Some(pos) => {
            let auth = &without_frag[..pos];
            let tail = &without_frag[pos..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (without_frag, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(DbError::InvalidArgument(
            "webhook URL missing authority host".into(),
        ));
    }
    if authority.contains('@') {
        return Err(DbError::PermissionDenied(
            "webhook URL userinfo ('user@host') rejected for SSRF safety".into(),
        ));
    }

    // Parse host (supporting bracketed IPv6) and optional port.
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| {
            DbError::InvalidArgument("webhook URL has unclosed IPv6 bracket".into())
        })?;
        let inner = &authority[1..close];
        if inner.is_empty() || inner.contains('%') {
            return Err(DbError::PermissionDenied(
                "webhook URL contains invalid or scoped IPv6 literal".into(),
            ));
        }
        let after = &authority[close + 1..];
        let port = if after.is_empty() {
            if is_https { 443 } else { 80 }
        } else if let Some(p_str) = after.strip_prefix(':') {
            let p = p_str.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid webhook port '{p_str}'"))
            })?;
            if p == 0 {
                return Err(DbError::InvalidArgument("webhook port cannot be 0".into()));
            }
            p
        } else {
            return Err(DbError::InvalidArgument(
                "unexpected trailing bytes after IPv6 literal in webhook URL".into(),
            ));
        };
        (inner.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p_str)) => {
                if h.contains(':') {
                    return Err(DbError::InvalidArgument(
                        "unbracketed IPv6 address in webhook URL".into(),
                    ));
                }
                let p = p_str.parse::<u16>().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid webhook port '{p_str}'"))
                })?;
                if p == 0 {
                    return Err(DbError::InvalidArgument("webhook port cannot be 0".into()));
                }
                (h.to_string(), p)
            }
            None => (authority.to_string(), if is_https { 443 } else { 80 }),
        }
    };

    if host.is_empty() {
        return Err(DbError::InvalidArgument("webhook URL has empty host".into()));
    }

    if !policy.allow_private_loopback_for_tests {
        let clean_host = host.trim_end_matches('.');
        if is_forbidden_hostname(clean_host) {
            return Err(DbError::PermissionDenied(format!(
                "SSRF blocked: webhook host '{host}' targets loopback/internal/metadata hostname"
            )));
        }
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if is_forbidden_ip(ip) {
                return Err(DbError::PermissionDenied(format!(
                    "SSRF blocked: webhook IP '{ip}' targets private, loopback, link-local, or metadata range"
                )));
            }
        } else if let Some(v4) = parse_obfuscated_ipv4(clean_host)
            && is_forbidden_ipv4(v4)
        {
            return Err(DbError::PermissionDenied(format!(
                "SSRF blocked: obfuscated webhook IP '{host}' ({v4}) targets forbidden range"
            )));
        }
    }

    Ok(ParsedWebhookUrl {
        raw_url: trimmed.to_string(),
        is_https,
        host,
        port,
        path_and_query,
    })
}

// ============================================================================
// AlertRule, StreamingEvent, AlertEvent
// ============================================================================

/// Upper bound on [`AlertRule::dedup_window_secs`]: 100 years.
pub const MAX_ALERT_DEDUP_WINDOW_SECS: u64 = 100 * 365 * 24 * 60 * 60;

/// Declarative continuous alert rule stored in the catalog and evaluated inline on ingest.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertRule {
    pub name: String,
    /// Strict tenant isolation scope. Rules ONLY inspect events with matching `tenant_id`
    /// unless `tenant_id == "*"` AND `is_global_superuser == true`.
    pub tenant_id: String,
    pub is_global_superuser: bool,
    pub metric_name: String,
    pub condition: AlertCondition,
    pub severity: AlertSeverity,
    /// Minimum milliseconds between consecutive alert firings for this rule (prevents storms).
    pub cooldown_ms: u64,
    /// Seconds of event time for which the rule skips a span version whose metric value it
    /// has already evaluated, counted from the newest event time recorded for the span. For
    /// an ingested span the event time is its end time (its start time when it has none), so
    /// while the span's dedup record is kept, a newer version with the same times stays
    /// skipped however late it arrives. `0`, the default, sets no limit: the span's dedup
    /// record is kept until the span passes the base table's TTL. With a window, a repeat
    /// whose event time is more than the window later is evaluated again, and when every rule
    /// sets a window, records older than the longest window are reclaimed. While the record
    /// is kept, an older version is always skipped; once the TTL or the window cutoff has
    /// reclaimed it, any version of the span is evaluated again.
    pub dedup_window_secs: u64,
    pub sink: AlertSinkConfig,
    pub enabled: bool,
    pub created_ns: u64,
}

impl AlertRule {
    /// Construct an enabled tenant-scoped continuous alert rule with sensible defaults.
    pub fn new(
        name: impl Into<String>,
        tenant_id: impl Into<String>,
        metric_name: impl Into<String>,
        condition: AlertCondition,
        severity: AlertSeverity,
        cooldown_ms: u64,
        sink: AlertSinkConfig,
    ) -> Self {
        Self {
            name: name.into(),
            tenant_id: tenant_id.into(),
            is_global_superuser: false,
            metric_name: metric_name.into(),
            condition,
            severity,
            cooldown_ms,
            dedup_window_secs: 0,
            sink,
            enabled: true,
            created_ns: now_unix_nanos(),
        }
    }

    /// Explicitly mark this rule as a superuser global rule (`tenant_id = "*"`).
    pub fn as_global_superuser(mut self) -> Self {
        self.tenant_id = GLOBAL_TENANT_SCOPE.to_string();
        self.is_global_superuser = true;
        self
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Unique catalog key `(tenant_id, name)` preventing cross-tenant name collisions.
    pub fn catalog_key(&self) -> (String, String) {
        (self.tenant_id.clone(), self.name.clone())
    }

    pub fn validate(&self, webhook_policy: &WebhookSecurityPolicy) -> Result<()> {
        let name = self.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(DbError::InvalidArgument(
                "alert rule name must be 1..=128 characters".into(),
            ));
        }
        if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(DbError::InvalidArgument(
                "alert rule name contains control characters".into(),
            ));
        }
        let tenant = self.tenant_id.trim();
        if tenant.is_empty() || tenant.len() > 128 {
            return Err(DbError::InvalidArgument(
                "alert rule tenant_id must be 1..=128 characters".into(),
            ));
        }
        if tenant.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(DbError::InvalidArgument(
                "alert rule tenant_id contains control characters".into(),
            ));
        }
        if tenant == GLOBAL_TENANT_SCOPE && !self.is_global_superuser {
            return Err(DbError::PermissionDenied(
                "wildcard '*' tenant_id requires explicit superuser global authorization".into(),
            ));
        }
        if self.is_global_superuser && tenant != GLOBAL_TENANT_SCOPE {
            return Err(DbError::InvalidArgument(
                "is_global_superuser rules must use tenant_id = '*'".into(),
            ));
        }
        self.condition.validate()?;
        if self.dedup_window_secs > MAX_ALERT_DEDUP_WINDOW_SECS {
            return Err(DbError::InvalidArgument(format!(
                "alert rule dedup_window_secs must be at most {MAX_ALERT_DEDUP_WINDOW_SECS}"
            )));
        }
        if let AlertSinkConfig::Webhook { url } = &self.sink {
            validate_webhook_url(url, webhook_policy)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(false)
    }

    /// Serialize rule JSON with webhook URL path/query redacted for non-admin callers (RT4-P1-3).
    pub fn to_json_redacted(&self) -> JsonValue {
        self.to_json_inner(true)
    }

    fn to_json_inner(&self, redact_webhook: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "is_global_superuser".into(),
            JsonValue::Bool(self.is_global_superuser),
        );
        m.insert(
            "metric_name".into(),
            JsonValue::String(self.metric_name.clone()),
        );
        m.insert("condition".into(), self.condition.to_json());
        m.insert("severity".into(), self.severity.to_json());
        m.insert("cooldown_ms".into(), JsonValue::Int(self.cooldown_ms as i64));
        // Written only when set, so a rule without a window serializes as before.
        if self.dedup_window_secs > 0 {
            m.insert(
                "dedup_window_secs".into(),
                JsonValue::Int(self.dedup_window_secs.min(MAX_ALERT_DEDUP_WINDOW_SECS) as i64),
            );
        }
        m.insert(
            "sink".into(),
            if redact_webhook {
                self.sink.to_json_redacted()
            } else {
                self.sink.to_json()
            },
        );
        m.insert("enabled".into(), JsonValue::Bool(self.enabled));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("alert rule missing 'name'".into()))?
            .to_string();
        let tenant_id = v
            .get("tenant_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("alert rule missing 'tenant_id'".into()))?
            .to_string();
        let is_global_superuser = v
            .get("is_global_superuser")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let metric_name = v
            .get("metric_name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let cond_val = v
            .get("condition")
            .ok_or_else(|| DbError::InvalidArgument("alert rule missing 'condition'".into()))?;
        let condition = AlertCondition::from_json(cond_val)?;
        let severity = match v.get("severity").and_then(|x| x.as_str()) {
            Some(s) => AlertSeverity::parse(s)?,
            None => AlertSeverity::Warning,
        };
        let cooldown_ms = v
            .get("cooldown_ms")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let dedup_window_secs = v
            .get("dedup_window_secs")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let sink = match v.get("sink") {
            Some(sv) => AlertSinkConfig::from_json(sv)?,
            None => AlertSinkConfig::InMemoryRing,
        };
        let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
        let created_ns = v
            .get("created_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);

        Ok(Self {
            name,
            tenant_id,
            is_global_superuser,
            metric_name,
            condition,
            severity,
            cooldown_ms,
            dedup_window_secs,
            sink,
            enabled,
            created_ns,
        })
    }
}

/// Lightweight telemetry event evaluated inline on the 16-stripe ingest hot path.
#[derive(Debug, Clone, Default)]
pub struct StreamingEvent {
    pub tenant_id: String,
    /// Event timestamp in Unix nanoseconds. If `0`, current wall-clock time is used.
    pub timestamp_ns: u64,
    pub trace_id: String,
    pub span_id: String,
    pub session_id: String,
    /// Primary metric name and numeric observation (e.g., `"latency_ms"`, `"cost_usd"`, `"reward"`).
    pub metric_name: String,
    pub metric_value: Option<f64>,
    /// Optional additional metrics carried by the same telemetry record.
    pub extra_metrics: Vec<(String, f64)>,
    /// Optional text payload (prompt, output, tool args/results) inspected by `PiiSecretLeak`.
    pub text_payload: Option<String>,
    /// Optional precomputed KV-cache hit ratio `[0.0, 1.0]`.
    pub kv_cache_hit_ratio: Option<f64>,
    /// Prompt token count for computing KV-cache hit ratio if `kv_cache_hit_ratio` is `None`.
    pub input_tokens: u64,
    /// Cached prefix tokens read from KV-cache.
    pub cache_read_tokens: u64,
    /// Autonomous driving / robotics Time-To-Collision in seconds.
    pub ttc_s: Option<f64>,
    /// Autonomous driving / robotics human takeover / disengagement signal.
    pub human_disengagement: Option<bool>,
    /// Real-time voice agent barge-in latency in milliseconds.
    pub barge_in_latency_ms: Option<f64>,
    /// Error status indicator for rolling error-rate safety triggers.
    pub is_error: Option<bool>,
}

impl StreamingEvent {
    /// Construct a numeric metric telemetry event.
    pub fn metric(
        tenant_id: impl Into<String>,
        metric_name: impl Into<String>,
        value: f64,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            metric_name: metric_name.into(),
            metric_value: Some(value),
            ..Self::default()
        }
    }

    /// Construct a text/LLM payload event for PII & secret leak scanning.
    pub fn text(tenant_id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            text_payload: Some(payload.into()),
            ..Self::default()
        }
    }

    /// Construct a KV-cache telemetry turn event from prompt and cache-read token counts.
    pub fn kv_cache(
        tenant_id: impl Into<String>,
        session_id: impl Into<String>,
        input_tokens: u64,
        cache_read_tokens: u64,
    ) -> Self {
        let ratio = if input_tokens > 0 {
            Some((cache_read_tokens as f64 / input_tokens as f64).clamp(0.0, 1.0))
        } else {
            None
        };
        Self {
            tenant_id: tenant_id.into(),
            session_id: session_id.into(),
            kv_cache_hit_ratio: ratio,
            input_tokens,
            cache_read_tokens,
            ..Self::default()
        }
    }

    /// Construct an autonomous driving / robotics Time-To-Collision event.
    pub fn safety_ttc(tenant_id: impl Into<String>, ttc_s: f64) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            metric_name: "ttc_s".into(),
            metric_value: Some(ttc_s),
            ttc_s: Some(ttc_s),
            ..Self::default()
        }
    }

    /// Construct an autonomous driving / robotics human disengagement event.
    pub fn safety_disengagement(tenant_id: impl Into<String>, disengaged: bool) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            human_disengagement: Some(disengaged),
            ..Self::default()
        }
    }

    /// Construct a voice agent barge-in latency event.
    pub fn safety_barge_in(tenant_id: impl Into<String>, barge_in_latency_ms: f64) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            metric_name: "barge_in_latency_ms".into(),
            metric_value: Some(barge_in_latency_ms),
            barge_in_latency_ms: Some(barge_in_latency_ms),
            ..Self::default()
        }
    }

    /// Bridge a TrajectDB [`Span`] directly into a [`StreamingEvent`] for Wave-2 ingest wiring.
    pub fn from_span(tenant_id: impl Into<String>, span: &Span) -> Self {
        let ts = if span.end_ns > 0 {
            span.end_ns
        } else if span.start_ns > 0 {
            span.start_ns
        } else {
            now_unix_nanos()
        };
        let duration_ms = span.duration_ms();
        let mut extra_metrics = Vec::with_capacity(4);
        extra_metrics.push(("latency_ms".to_string(), duration_ms));
        if span.cost_usd > 0.0 {
            extra_metrics.push(("cost_usd".to_string(), span.cost_usd));
        }
        if span.input_tokens > 0 {
            extra_metrics.push(("input_tokens".to_string(), span.input_tokens as f64));
        }
        if span.output_tokens > 0 {
            extra_metrics.push(("output_tokens".to_string(), span.output_tokens as f64));
        }
        for (k, v) in &span.attributes {
            if let Some(f) = v.as_f64()
                && !matches!(k.as_str(), "ttc_s" | "barge_in_latency_ms" | "kv_cache_hit_ratio")
            {
                extra_metrics.push((k.clone(), f));
            }
        }

        let kv_ratio = if span.input_tokens > 0 {
            Some((span.cache_read_tokens as f64 / span.input_tokens as f64).clamp(0.0, 1.0))
        } else {
            span.attributes
                .get("kv_cache_hit_ratio")
                .and_then(|v| v.as_f64())
        };

        let mut text_parts = String::new();
        for msg in &span.input_messages {
            if !msg.content.is_empty() {
                if !text_parts.is_empty() {
                    text_parts.push('\n');
                }
                text_parts.push_str(&msg.content);
            }
        }
        for field in [
            &span.output_text,
            &span.tool_args,
            &span.tool_result,
            &span.status_message,
        ] {
            if !field.is_empty() {
                if !text_parts.is_empty() {
                    text_parts.push('\n');
                }
                text_parts.push_str(field);
            }
        }

        Self {
            tenant_id: tenant_id.into(),
            timestamp_ns: ts,
            trace_id: span.trace_id.to_hex(),
            span_id: span.span_id.to_hex(),
            session_id: span.session_id.clone(),
            metric_name: "duration_ms".to_string(),
            metric_value: Some(duration_ms),
            extra_metrics,
            text_payload: if text_parts.is_empty() {
                None
            } else {
                Some(text_parts)
            },
            kv_cache_hit_ratio: kv_ratio,
            input_tokens: span.input_tokens,
            cache_read_tokens: span.cache_read_tokens,
            ttc_s: span.attributes.get("ttc_s").and_then(|v| v.as_f64()),
            human_disengagement: span
                .attributes
                .get("human_disengagement")
                .and_then(|v| v.as_bool()),
            barge_in_latency_ms: span
                .attributes
                .get("barge_in_latency_ms")
                .and_then(|v| v.as_f64()),
            is_error: Some(span.status == SpanStatus::Error),
        }
    }

    pub fn with_timestamp_ns(mut self, ts_ns: u64) -> Self {
        self.timestamp_ns = ts_ns;
        self
    }

    pub fn with_trace_id(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = trace_id.into();
        self
    }

    pub fn with_span_id(mut self, span_id: impl Into<String>) -> Self {
        self.span_id = span_id.into();
        self
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    pub fn with_extra_metric(mut self, name: impl Into<String>, value: f64) -> Self {
        self.extra_metrics.push((name.into(), value));
        self
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text_payload = Some(text.into());
        self
    }

    pub fn with_kv_hit_ratio(mut self, ratio: f64) -> Self {
        self.kv_cache_hit_ratio = Some(ratio);
        self
    }

    pub fn with_ttc_s(mut self, ttc_s: f64) -> Self {
        self.ttc_s = Some(ttc_s);
        self
    }

    pub fn with_human_disengagement(mut self, disengaged: bool) -> Self {
        self.human_disengagement = Some(disengaged);
        self
    }

    pub fn with_barge_in_latency_ms(mut self, ms: f64) -> Self {
        self.barge_in_latency_ms = Some(ms);
        self
    }

    pub fn with_is_error(mut self, is_error: bool) -> Self {
        self.is_error = Some(is_error);
        self
    }

    /// Resolve a named numeric metric without heap allocation.
    #[inline]
    pub fn lookup_metric(&self, target_metric: &str) -> Option<f64> {
        if let Some(v) = self.metric_value
            && (target_metric.is_empty() || self.metric_name == target_metric)
        {
            return Some(v);
        }
        match target_metric {
            "ttc_s" => {
                if let Some(v) = self.ttc_s {
                    return Some(v);
                }
            }
            "barge_in_latency_ms" => {
                if let Some(v) = self.barge_in_latency_ms {
                    return Some(v);
                }
            }
            "kv_cache_hit_ratio" => {
                if let Some(v) = self.effective_kv_hit_ratio() {
                    return Some(v);
                }
            }
            _ => {}
        }
        for (k, v) in &self.extra_metrics {
            if k == target_metric {
                return Some(*v);
            }
        }
        None
    }

    #[inline]
    pub fn effective_kv_hit_ratio(&self) -> Option<f64> {
        if let Some(r) = self.kv_cache_hit_ratio {
            return Some(r);
        }
        if self.input_tokens > 0 {
            return Some((self.cache_read_tokens as f64 / self.input_tokens as f64).clamp(0.0, 1.0));
        }
        None
    }
}

/// Fired alert event emitted by [`StreamingAlertEngine`] and dispatched to sinks/SSE/history.
#[derive(Debug, Clone)]
pub struct AlertEvent {
    pub seq_id: u64,
    pub rule_name: String,
    /// Tenant scope of the triggering telemetry event (strictly enforced in history & SSE queries).
    pub tenant_id: String,
    /// Tenant scope of the matching rule (`tenant_id` or `"*"` for global superuser rules).
    pub rule_tenant_id: String,
    pub metric_name: String,
    pub condition_kind: String,
    pub severity: AlertSeverity,
    pub timestamp_ns: u64,
    pub trace_id: String,
    pub span_id: String,
    pub session_id: String,
    pub observed_value: Option<f64>,
    pub threshold_value: Option<f64>,
    /// Human-readable alert explanation. NEVER contains raw PII/secrets.
    pub message: String,
    pub details: BTreeMap<String, JsonValue>,
}

impl AlertEvent {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq_id".into(), JsonValue::Int(self.seq_id as i64));
        m.insert("rule_name".into(), JsonValue::String(self.rule_name.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "rule_tenant_id".into(),
            JsonValue::String(self.rule_tenant_id.clone()),
        );
        m.insert(
            "metric_name".into(),
            JsonValue::String(self.metric_name.clone()),
        );
        m.insert(
            "condition_kind".into(),
            JsonValue::String(self.condition_kind.clone()),
        );
        m.insert("severity".into(), self.severity.to_json());
        m.insert(
            "timestamp_ns".into(),
            JsonValue::Int(self.timestamp_ns as i64),
        );
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("span_id".into(), JsonValue::String(self.span_id.clone()));
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert(
            "observed_value".into(),
            match self.observed_value {
                Some(v) => JsonValue::Float(v),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "threshold_value".into(),
            match self.threshold_value {
                Some(v) => JsonValue::Float(v),
                None => JsonValue::Null,
            },
        );
        m.insert("message".into(), JsonValue::String(self.message.clone()));
        m.insert("details".into(), JsonValue::Object(self.details.clone()));
        JsonValue::Object(m)
    }

    /// Format as an RFC-compliant Server-Sent Events (SSE) frame for `/api/v1/alerts/stream`.
    pub fn to_sse_frame(&self) -> String {
        let data = self.to_json().to_canonical_string();
        format!("id: {}\nevent: alert\ndata: {}\n\n", self.seq_id, data)
    }

    /// Format as a JSON-RPC 2.0 MCP notification payload.
    pub fn to_mcp_notification_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
        m.insert(
            "method".into(),
            JsonValue::String("notifications/trajectdb/alert".into()),
        );
        m.insert("params".into(), self.to_json());
        JsonValue::Object(m)
    }
}

// ============================================================================
// Fast Zero-Allocation 6-Class PII & Secret Detector + Luhn Validator
// ============================================================================

/// Verify the ISO/IEC 7812 Luhn mod-10 checksum over raw decimal digit values (`0..=9`).
#[inline]
pub fn is_valid_luhn(digits: &[u8]) -> bool {
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let first = digits[0];
    let mut all_same = true;
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        if d > 9 {
            return false;
        }
        if d != first {
            all_same = false;
        }
        let mut v = d as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    !all_same && sum.is_multiple_of(10)
}

#[inline]
fn is_valid_card_iin(digits: &[u8]) -> bool {
    let n = digits.len();
    if !(13..=19).contains(&n) {
        return false;
    }
    let d0 = digits[0];
    let p2 = d0 * 10 + digits[1];
    let p3 = (p2 as u16) * 10 + (digits[2] as u16);
    let p4 = p3 * 10 + (digits[3] as u16);
    // Visa (4..., len 13/16/19)
    if d0 == 4 && (n == 13 || n == 16 || n == 19) {
        return true;
    }
    // Mastercard (51-55 or 2221-2720, len 16)
    if n == 16 && ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) {
        return true;
    }
    // American Express (34 or 37, len 15)
    if n == 15 && (p2 == 34 || p2 == 37) {
        return true;
    }
    // Discover (6011, 65, 644-649, 622126-622925, len 16-19)
    if (16..=19).contains(&n)
        && (p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) || p2 == 62)
    {
        return true;
    }
    // Diners Club (300-305, 36, 38, 39, len 14-19) & JCB (3528-3589, len 16-19)
    if (14..=19).contains(&n)
        && ((300..=305).contains(&p3) || p2 == 36 || p2 == 38 || p2 == 39)
    {
        return true;
    }
    if (16..=19).contains(&n) && (3528..=3589).contains(&p4) {
        return true;
    }
    false
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[inline]
fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

#[inline]
fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

fn check_private_key_at(bytes: &[u8], pos: usize) -> bool {
    // Matches "-----BEGIN " followed within 40 bytes by "PRIVATE KEY-----" or "PGP PRIVATE KEY BLOCK-----".
    const PREFIX: &[u8] = b"-----BEGIN ";
    if pos + PREFIX.len() + 16 > bytes.len() {
        return false;
    }
    if &bytes[pos..pos + PREFIX.len()] != PREFIX {
        return false;
    }
    let window_end = (pos + PREFIX.len() + 48).min(bytes.len());
    let tail = &bytes[pos + PREFIX.len()..window_end];
    tail.windows(16).any(|w| w == b"PRIVATE KEY-----")
        || tail.windows(26).any(|w| w == b"PGP PRIVATE KEY BLOCK-----")
}

fn check_email_at_at_sign(bytes: &[u8], at: usize) -> Option<usize> {
    if at == 0 || at + 4 > bytes.len() {
        return None;
    }
    // Walk left for local-part (max 64 bytes).
    let mut start = at;
    while start > 0 && at - start < 65 && is_email_local_byte(bytes[start - 1]) {
        start -= 1;
    }
    let local_len = at - start;
    if local_len == 0 || local_len > 64 {
        return None;
    }
    if start > 0 && is_email_local_byte(bytes[start - 1]) {
        return None;
    }
    let local = &bytes[start..at];
    if local[0] == b'.' || local[local_len - 1] == b'.' {
        return None;
    }
    if local.windows(2).any(|w| w == b"..") {
        return None;
    }

    // Walk right for domain-part (max 253 bytes).
    let mut end = at + 1;
    while end < bytes.len() && end - (at + 1) < 254 && is_email_domain_byte(bytes[end]) {
        end += 1;
    }
    let domain = &bytes[at + 1..end];
    if domain.len() < 3 || domain.len() > 253 {
        return None;
    }
    if domain[0] == b'.'
        || domain[0] == b'-'
        || domain[domain.len() - 1] == b'.'
        || domain[domain.len() - 1] == b'-'
    {
        return None;
    }
    // Validate domain labels and alphabetic TLD of length 2..=24.
    let mut dot_count = 0usize;
    let mut last_dot = 0usize;
    let mut label_start = 0usize;
    for (i, &b) in domain.iter().enumerate() {
        if b == b'.' {
            let label = &domain[label_start..i];
            if label.is_empty()
                || label.len() > 63
                || label[0] == b'-'
                || label[label.len() - 1] == b'-'
            {
                return None;
            }
            dot_count += 1;
            last_dot = i;
            label_start = i + 1;
        }
    }
    if dot_count == 0 {
        return None;
    }
    let tld = &domain[last_dot + 1..];
    if !(2..=24).contains(&tld.len()) || !tld.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    Some(start)
}

fn check_ssn_at_first_dash(bytes: &[u8], dash1: usize) -> Option<usize> {
    // Format: AAA-GG-SSSS -> dash1 at start+3, dash2 at start+6, total 11 bytes.
    if dash1 < 3 || dash1 + 7 >= bytes.len() {
        return None;
    }
    let start = dash1 - 3;
    let end = start + 11;
    if bytes[start + 6] != b'-' {
        return None;
    }
    // Strict boundary check: avoid matching inside longer digit/alphanumeric/hyphenated tokens (e.g. UUIDs).
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'-') {
        return None;
    }
    if end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
        return None;
    }
    let s = &bytes[start..end];
    if !(s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2].is_ascii_digit()
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[7].is_ascii_digit()
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10].is_ascii_digit())
    {
        return None;
    }
    let area = (s[0] - b'0') as u16 * 100 + (s[1] - b'0') as u16 * 10 + (s[2] - b'0') as u16;
    let group = (s[4] - b'0') as u16 * 10 + (s[5] - b'0') as u16;
    let serial = (s[7] - b'0') as u16 * 1000
        + (s[8] - b'0') as u16 * 100
        + (s[9] - b'0') as u16 * 10
        + (s[10] - b'0') as u16;
    // SSA allocation rules: area cannot be 000, 666, or 900-999; group != 00; serial != 0000.
    if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
        return None;
    }
    Some(start)
}

fn check_jwt_at(bytes: &[u8], pos: usize) -> bool {
    // JWT: eyJ<b64url+>.<b64url+>.<b64url+>
    if pos + 30 > bytes.len() {
        return false;
    }
    if pos > 0 && (is_b64url_byte(bytes[pos - 1]) || bytes[pos - 1] == b'.') {
        return false;
    }
    if &bytes[pos..pos + 3] != b"eyJ" {
        return false;
    }
    // Segment 1 (header): >= 8 base64url chars
    let mut i = pos;
    while i < bytes.len() && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    let seg1_len = i - pos;
    if seg1_len < 8 || i >= bytes.len() || bytes[i] != b'.' {
        return false;
    }
    // Segment 2 (payload): >= 8 base64url chars
    let seg2_start = i + 1;
    i = seg2_start;
    while i < bytes.len() && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    let seg2_len = i - seg2_start;
    if seg2_len < 8 || i >= bytes.len() || bytes[i] != b'.' {
        return false;
    }
    // Segment 3 (signature): >= 8 base64url chars, not followed by another '.'
    let seg3_start = i + 1;
    i = seg3_start;
    while i < bytes.len() && is_b64url_byte(bytes[i]) {
        i += 1;
    }
    let seg3_len = i - seg3_start;
    if seg3_len < 8 {
        return false;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        return false;
    }
    true
}

fn check_api_key_at(bytes: &[u8], pos: usize) -> bool {
    if pos > 0 && is_word_byte(bytes[pos - 1]) {
        return false;
    }
    let rem = &bytes[pos..];
    if rem.len() < 20 {
        return false;
    }
    let token_len = |slice: &[u8], allow_dot: bool| -> usize {
        let mut n = 0usize;
        while n < slice.len() {
            let b = slice[n];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || (allow_dot && b == b'.') {
                n += 1;
            } else {
                break;
            }
        }
        n
    };

    match rem[0] {
        b's' => {
            // OpenAI / Anthropic / Stripe secret keys: sk-..., sk-proj-..., sk-ant-..., sk_live_..., sk_test_...
            if rem.starts_with(b"sk-") || rem.starts_with(b"sk_live_") || rem.starts_with(b"sk_test_")
            {
                let n = token_len(rem, false);
                if n >= 20 {
                    let body = &rem[3..n];
                    let has_digit = body.iter().any(u8::is_ascii_digit);
                    let has_alpha = body.iter().any(u8::is_ascii_alphabetic);
                    if (has_digit && has_alpha) || n >= 32 {
                        return true;
                    }
                }
            }
        }
        b'p' if rem.starts_with(b"pk_live_") => {
            if token_len(rem, false) >= 24 {
                return true;
            }
        }
        b'r' if rem.starts_with(b"rk_live_") => {
            if token_len(rem, false) >= 24 {
                return true;
            }
        }
        b'w' if rem.starts_with(b"whsec_") => {
            if token_len(rem, false) >= 24 {
                return true;
            }
        }
        b'A' => {
            // AWS Access Key ID: AKIA / ASIA + 16 uppercase alphanumeric
            if (rem.starts_with(b"AKIA") || rem.starts_with(b"ASIA")) && rem.len() >= 20 {
                let is_upper_alnum = rem[4..20]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
                let clean_end = rem.len() == 20 || !is_word_byte(rem[20]);
                if is_upper_alnum && clean_end {
                    return true;
                }
            }
            // Google API Key: AIza + 35 [A-Za-z0-9_-]
            if rem.starts_with(b"AIza") && rem.len() >= 39 {
                let n = token_len(rem, false);
                if n == 39 {
                    return true;
                }
            }
        }
        b'g' => {
            if rem.starts_with(b"ghp_")
                || rem.starts_with(b"gho_")
                || rem.starts_with(b"ghu_")
                || rem.starts_with(b"ghs_")
                || rem.starts_with(b"ghr_")
                || rem.starts_with(b"github_pat_")
            {
                let n = token_len(rem, false);
                if n >= 24 {
                    return true;
                }
            } else if rem.starts_with(b"gsk_") {
                let n = token_len(rem, false);
                if n >= 28 {
                    return true;
                }
            }
        }
        b'x' if rem.starts_with(b"xoxb-")
            || rem.starts_with(b"xoxp-")
            || rem.starts_with(b"xoxa-")
            || rem.starts_with(b"xoxr-")
            || rem.starts_with(b"xoxs-") =>
        {
            if token_len(rem, false) >= 22 {
                return true;
            }
        }
        b'h' if rem.starts_with(b"hf_") => {
            if token_len(rem, false) >= 27 {
                return true;
            }
        }
        b'S' if rem.starts_with(b"SG.") => {
            let n = token_len(rem, true);
            if n >= 24 && rem[3..n].contains(&b'.') {
                return true;
            }
        }
        _ => {}
    }
    false
}

fn check_credit_card_at(bytes: &[u8], pos: usize) -> bool {
    if pos + 13 > bytes.len() {
        return false;
    }
    if pos > 0 && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'.') {
        return false;
    }
    let mut digits = [0u8; 20];
    let mut count = 0usize;
    let mut i = pos;
    let mut last_was_sep = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            if count >= 20 {
                return false; // Too many digits for a payment card PAN
            }
            digits[count] = b - b'0';
            count += 1;
            last_was_sep = false;
            i += 1;
        } else if (b == b' ' || b == b'-') && !last_was_sep {
            // Only treat separator as part of card number if immediately followed by a digit.
            if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                last_was_sep = true;
                i += 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
        return false;
    }
    if !(13..=19).contains(&count) {
        return false;
    }
    is_valid_card_iin(&digits[..count]) && is_valid_luhn(&digits[..count])
}

/// Const 256-byte prefilter lookup table mapping each byte to the bitmask of [`PiiClass`]es
/// that can trigger at that byte position. Allows skipping ~85–95% of clean prose in 1 L1 load.
const PII_TRIGGER_TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    // Email triggers on '@'
    t[b'@' as usize] |= PiiClass::Email.bit();
    // PrivateKey and SSN trigger on '-'
    t[b'-' as usize] |= PiiClass::PrivateKey.bit() | PiiClass::Ssn.bit();
    // JWT triggers on 'e' ("eyJ...")
    t[b'e' as usize] |= PiiClass::Jwt.bit();
    // ApiKey triggers on prefix first bytes
    t[b's' as usize] |= PiiClass::ApiKey.bit();
    t[b'p' as usize] |= PiiClass::ApiKey.bit();
    t[b'r' as usize] |= PiiClass::ApiKey.bit();
    t[b'w' as usize] |= PiiClass::ApiKey.bit();
    t[b'A' as usize] |= PiiClass::ApiKey.bit();
    t[b'g' as usize] |= PiiClass::ApiKey.bit();
    t[b'x' as usize] |= PiiClass::ApiKey.bit();
    t[b'h' as usize] |= PiiClass::ApiKey.bit();
    t[b'S' as usize] |= PiiClass::ApiKey.bit();
    // CreditCard triggers on starting IIN digits '2'..='6'
    t[b'2' as usize] |= PiiClass::CreditCard.bit();
    t[b'3' as usize] |= PiiClass::CreditCard.bit();
    t[b'4' as usize] |= PiiClass::CreditCard.bit();
    t[b'5' as usize] |= PiiClass::CreditCard.bit();
    t[b'6' as usize] |= PiiClass::CreditCard.bit();
    t
};

/// Fast zero-allocation single-pass 6-class PII & secret scanner.
///
/// Scans `text` strictly on the stack (`0` heap allocations), clearing each class bit from
/// `pending` the moment it matches so no class is ever re-checked redundantly.
pub fn scan_pii_zero_alloc(text: &str, enabled_mask: u8) -> PiiScanResult {
    let mut pending = enabled_mask & PiiClass::ALL_MASK;
    if pending == 0 || text.is_empty() {
        return PiiScanResult::default();
    }
    let bytes = text.as_bytes();
    let mut matched_mask: u8 = 0;
    let mut first_offset: Option<usize> = None;

    let record = |cls: PiiClass, offset: usize, matched: &mut u8, pend: &mut u8, first: &mut Option<usize>| {
        *matched |= cls.bit();
        *pend &= !cls.bit();
        *first = Some(match *first {
            Some(prev) => prev.min(offset),
            None => offset,
        });
    };

    for (i, &b) in bytes.iter().enumerate() {
        let hits = PII_TRIGGER_TABLE[b as usize] & pending;
        if hits == 0 {
            continue;
        }
        if (hits & PiiClass::Email.bit()) != 0
            && let Some(start) = check_email_at_at_sign(bytes, i)
        {
            record(PiiClass::Email, start, &mut matched_mask, &mut pending, &mut first_offset);
        }
        if (hits & PiiClass::PrivateKey.bit()) != 0 && check_private_key_at(bytes, i) {
            record(
                PiiClass::PrivateKey,
                i,
                &mut matched_mask,
                &mut pending,
                &mut first_offset,
            );
        }
        if (hits & PiiClass::Ssn.bit()) != 0
            && let Some(start) = check_ssn_at_first_dash(bytes, i)
        {
            record(PiiClass::Ssn, start, &mut matched_mask, &mut pending, &mut first_offset);
        }
        if (hits & PiiClass::Jwt.bit()) != 0 && check_jwt_at(bytes, i) {
            record(PiiClass::Jwt, i, &mut matched_mask, &mut pending, &mut first_offset);
        }
        if (hits & PiiClass::ApiKey.bit()) != 0 && check_api_key_at(bytes, i) {
            record(PiiClass::ApiKey, i, &mut matched_mask, &mut pending, &mut first_offset);
        }
        if (hits & PiiClass::CreditCard.bit()) != 0 && check_credit_card_at(bytes, i) {
            record(
                PiiClass::CreditCard,
                i,
                &mut matched_mask,
                &mut pending,
                &mut first_offset,
            );
        }
        if pending == 0 {
            break;
        }
    }

    PiiScanResult {
        matched_mask,
        first_match_offset: first_offset,
    }
}

// ============================================================================
// Online Per-Rule Runtime State Machines (Zero-Allocation Hot Path)
// ============================================================================

struct CusumState {
    target_mean: f64,
    slack_k: f64,
    threshold_h: f64,
    reset_on_fire: bool,
    s_hi: f64,
    s_lo: f64,
    samples: u64,
}

struct PsiState {
    bin_edges: Vec<f64>,
    expected_probs: Vec<f64>,
    expected_ln: Vec<f64>,
    window_size: usize,
    min_samples: usize,
    psi_threshold: f64,
    ring_bins: Vec<u16>,
    counts: Vec<u32>,
    head: usize,
    filled: usize,
    last_psi: f64,
}

impl PsiState {
    fn new(
        bin_edges: Vec<f64>,
        baseline_probs: Vec<f64>,
        window_size: usize,
        min_samples: usize,
        psi_threshold: f64,
    ) -> Self {
        let sum: f64 = baseline_probs.iter().sum();
        let inv = if sum > 0.0 { 1.0 / sum } else { 1.0 };
        let expected_probs: Vec<f64> = baseline_probs
            .iter()
            .map(|&p| (p * inv).max(PSI_EPSILON))
            .collect();
        let expected_ln: Vec<f64> = expected_probs.iter().map(|&p| p.ln()).collect();
        let num_bins = expected_probs.len();
        Self {
            bin_edges,
            expected_probs,
            expected_ln,
            window_size,
            min_samples: min_samples.max(2).min(window_size),
            psi_threshold,
            ring_bins: vec![0u16; window_size],
            counts: vec![0u32; num_bins],
            head: 0,
            filled: 0,
            last_psi: 0.0,
        }
    }

    #[inline]
    fn update_and_eval(&mut self, x: f64) -> Option<f64> {
        if !x.is_finite() {
            return None;
        }
        let bin = self.bin_edges.partition_point(|&e| e <= x);
        if self.filled == self.window_size {
            let old_bin = self.ring_bins[self.head] as usize;
            self.counts[old_bin] = self.counts[old_bin].saturating_sub(1);
        } else {
            self.filled += 1;
        }
        self.ring_bins[self.head] = bin as u16;
        self.counts[bin] += 1;
        self.head += 1;
        if self.head == self.window_size {
            self.head = 0;
        }
        if self.filled < self.min_samples {
            return None;
        }
        let inv_n = 1.0 / (self.filled as f64);
        let mut psi = 0.0f64;
        for i in 0..self.expected_probs.len() {
            let actual = ((self.counts[i] as f64) * inv_n).max(PSI_EPSILON);
            let expected = self.expected_probs[i];
            psi += (actual - expected) * (actual.ln() - self.expected_ln[i]);
        }
        let psi = psi.max(0.0);
        self.last_psi = psi;
        Some(psi)
    }
}

/// Exact O(N/2) zero-allocation sliding Median & MAD state backed by a FIFO ring + sorted array.
struct RollingMadState {
    window_size: usize,
    z_sigma: f64,
    min_samples: usize,
    min_mad: f64,
    ring: Vec<f64>,
    sorted: Vec<f64>,
    head: usize,
}

impl RollingMadState {
    fn new(window_size: usize, z_sigma: f64, min_samples: usize, min_mad: f64) -> Self {
        Self {
            window_size,
            z_sigma,
            min_samples: min_samples.max(3).min(window_size),
            min_mad,
            ring: Vec::with_capacity(window_size),
            sorted: Vec::with_capacity(window_size),
            head: 0,
        }
    }

    /// Compute exact `(median, mad)` from `self.sorted` in O(N/2) time and 0 heap allocations.
    #[inline]
    fn exact_median_and_mad(&self) -> (f64, f64) {
        exact_median_and_mad_sorted(&self.sorted)
    }

    #[inline]
    fn push_value(&mut self, x: f64) {
        if self.ring.len() < self.window_size {
            self.ring.push(x);
            let ins = self.sorted.partition_point(|&v| v < x);
            self.sorted.insert(ins, x);
        } else {
            let old = self.ring[self.head];
            self.ring[self.head] = x;
            self.head += 1;
            if self.head == self.window_size {
                self.head = 0;
            }
            // In-place shift in `self.sorted`: 1 binary search + 1 contiguous copy_within!
            let old_pos = self
                .sorted
                .binary_search_by(|v| v.total_cmp(&old))
                .unwrap_or_else(|i| i.min(self.sorted.len() - 1));
            let new_pos = self.sorted.partition_point(|&v| v < x);
            if old_pos < new_pos {
                let target = new_pos - 1;
                if old_pos < target {
                    self.sorted.copy_within(old_pos + 1..=target, old_pos);
                }
                self.sorted[target] = x;
            } else {
                if new_pos < old_pos {
                    self.sorted.copy_within(new_pos..old_pos, new_pos + 1);
                }
                self.sorted[new_pos] = x;
            }
        }
    }

    /// Evaluate `x` against the existing rolling window, then push `x` into the window.
    /// Returns `Some((median, mad, z_score))` if `|x - median| > z_sigma * 1.4826 * max(mad, min_mad)`.
    #[inline]
    fn eval_and_update(&mut self, x: f64) -> Option<(f64, f64, f64)> {
        if !x.is_finite() {
            return None;
        }
        let fired = if self.sorted.len() >= self.min_samples {
            let (median, mad) = self.exact_median_and_mad();
            if !median.is_finite() || !mad.is_finite() {
                None
            } else {
                let raw_dev = (x - median).abs();
                let dev = if raw_dev.is_finite() {
                    raw_dev
                } else {
                    f64::MAX / 4.0
                };
                let eff_mad = mad.max(self.min_mad);
                let raw_scale = MAD_NORMAL_SCALE * eff_mad;
                let scale = if raw_scale.is_finite() {
                    raw_scale
                } else {
                    f64::MAX / 4.0
                };
                let limit = self.z_sigma * scale;
                if dev > 0.0 && limit.is_finite() && dev > limit {
                    let z = if scale > 0.0 {
                        let ratio = dev / scale;
                        if ratio.is_finite() {
                            ratio
                        } else {
                            f64::MAX / 4.0
                        }
                    } else {
                        f64::MAX / 4.0
                    };
                    Some((median, mad, z))
                } else {
                    None
                }
            }
        } else {
            None
        };
        self.push_value(x);
        fired
    }
}

/// Overflow-safe midpoint for two finite floats `a <= b` (prevents `1e308 + 1e308 -> inf`).
#[inline]
fn finite_midpoint(a: f64, b: f64) -> f64 {
    let diff = b - a;
    if diff.is_finite() {
        a + 0.5 * diff
    } else {
        (a * 0.5) + (b * 0.5)
    }
}

/// Exact O(N/2) two-pointer computation of `(median, MAD)` on an already-sorted non-empty slice.
#[inline]
pub fn exact_median_and_mad_sorted(sorted: &[f64]) -> (f64, f64) {
    let n = sorted.len();
    debug_assert!(n > 0);
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        finite_midpoint(sorted[n / 2 - 1], sorted[n / 2])
    };
    if n == 1 {
        return (median, 0.0);
    }
    // Left half walking downward produces `median - sorted[l]` in monotonically non-decreasing order.
    // Right half walking upward produces `sorted[r] - median` in monotonically non-decreasing order.
    let mut left_idx: isize = if n % 2 == 1 {
        (n / 2) as isize
    } else {
        (n / 2 - 1) as isize
    };
    let mut right_idx: usize = if n % 2 == 1 { n / 2 + 1 } else { n / 2 };

    let target_step = n / 2;
    let mut prev = 0.0f64;
    let mut curr = 0.0f64;
    let clamped_abs_diff = |a: f64, b: f64| -> f64 {
        let d = (a - b).abs();
        if d.is_finite() { d } else { f64::MAX / 4.0 }
    };
    for _ in 0..=target_step {
        let next_dev = match (left_idx >= 0, right_idx < n) {
            (true, true) => {
                let dl = clamped_abs_diff(median, sorted[left_idx as usize]);
                let dr = clamped_abs_diff(sorted[right_idx], median);
                if dl <= dr {
                    left_idx -= 1;
                    dl
                } else {
                    right_idx += 1;
                    dr
                }
            }
            (true, false) => {
                let dl = clamped_abs_diff(median, sorted[left_idx as usize]);
                left_idx -= 1;
                dl
            }
            (false, true) => {
                let dr = clamped_abs_diff(sorted[right_idx], median);
                right_idx += 1;
                dr
            }
            (false, false) => break,
        };
        prev = curr;
        curr = next_dev;
    }
    let mad = if n % 2 == 1 {
        curr
    } else {
        finite_midpoint(prev, curr)
    };
    (median, mad)
}

struct KvCacheCliffState {
    min_hit_ratio: f64,
    min_consecutive: u32,
    min_prompt_tokens: u64,
    global_consecutive: u32,
    /// Bounded per-session tracker: `session_id -> (consecutive_misses, last_touch_seq)`.
    sessions: HashMap<String, (u32, u64)>,
    touch_seq: u64,
}

impl KvCacheCliffState {
    fn new(min_hit_ratio: f64, min_consecutive: u32, min_prompt_tokens: u64) -> Self {
        Self {
            min_hit_ratio,
            min_consecutive,
            min_prompt_tokens,
            global_consecutive: 0,
            sessions: HashMap::new(),
            touch_seq: 0,
        }
    }

    fn update(&mut self, session_id: &str, hit_ratio: f64, input_tokens: u64) -> Option<u32> {
        if !hit_ratio.is_finite() {
            return None;
        }
        if self.min_prompt_tokens > 0 && input_tokens > 0 && input_tokens < self.min_prompt_tokens {
            return None;
        }
        let breached = hit_ratio < self.min_hit_ratio;
        if session_id.is_empty() {
            if breached {
                self.global_consecutive = self.global_consecutive.saturating_add(1);
                if self.global_consecutive >= self.min_consecutive {
                    return Some(self.global_consecutive);
                }
            } else {
                self.global_consecutive = 0;
            }
            return None;
        }

        self.touch_seq = self.touch_seq.wrapping_add(1);
        let seq = self.touch_seq;
        if let Some((cnt, last_seq)) = self.sessions.get_mut(session_id) {
            *last_seq = seq;
            if breached {
                *cnt = cnt.saturating_add(1);
                if *cnt >= self.min_consecutive {
                    return Some(*cnt);
                }
            } else {
                *cnt = 0;
            }
            return None;
        }

        if !breached {
            return None;
        }
        // Evict oldest entries if session tracker reaches bounded cap.
        if self.sessions.len() >= MAX_KV_TRACKED_SESSIONS {
            let cutoff = seq.saturating_sub((MAX_KV_TRACKED_SESSIONS / 2) as u64);
            self.sessions.retain(|_, (_, ts)| *ts >= cutoff);
            if self.sessions.len() >= MAX_KV_TRACKED_SESSIONS {
                self.sessions.clear();
            }
        }
        self.sessions.insert(session_id.to_string(), (1, seq));
        if 1 >= self.min_consecutive {
            Some(1)
        } else {
            None
        }
    }
}

enum SafetyRuntime {
    TimeToCollision { min_ttc_s: f64 },
    HumanDisengagement,
    BargeInLatency { max_ms: f64 },
    RollingErrorRate {
        max_error_rate: f64,
        window_size: usize,
        min_samples: usize,
        ring: Vec<u8>,
        head: usize,
        filled: usize,
        error_count: usize,
    },
}

enum ConditionRuntime {
    Cusum(CusumState),
    Psi(PsiState),
    RollingMad(RollingMadState),
    Pii,
    KvCacheCliff(KvCacheCliffState),
    Safety(SafetyRuntime),
    MetricThreshold {
        op: ComparisonOp,
        threshold: f64,
        consecutive_breaches: u32,
        consecutive: u32,
    },
}

struct RuleRuntime {
    condition: ConditionRuntime,
    last_fired_ns: Option<u64>,
}

/// Lightweight stack-allocated trigger output before formatting an [`AlertEvent`].
/// Keeping this allocation-free lets cooldown-suppressed firings perform ZERO heap allocations!
enum TriggeredMatch {
    Cusum {
        observed: f64,
        threshold: f64,
        s_hi: f64,
        s_lo: f64,
        is_upper: bool,
    },
    Psi {
        psi: f64,
        threshold: f64,
        samples: usize,
    },
    RollingMad {
        observed: f64,
        median: f64,
        mad: f64,
        z_score: f64,
        z_threshold: f64,
    },
    Pii {
        matched_mask: u8,
        first_offset: Option<usize>,
    },
    KvCacheCliff {
        hit_ratio: f64,
        threshold: f64,
        consecutive: u32,
    },
    SafetyTtc {
        ttc_s: f64,
        min_ttc_s: f64,
    },
    SafetyDisengagement,
    SafetyBargeIn {
        barge_in_ms: f64,
        max_ms: f64,
    },
    SafetyErrorRate {
        error_rate: f64,
        max_error_rate: f64,
        errors: usize,
        samples: usize,
    },
    MetricThreshold {
        observed: f64,
        threshold: f64,
        op: ComparisonOp,
        consecutive: u32,
    },
}

struct RuleSlot {
    rule: AlertRule,
    parsed_webhook: Option<ParsedWebhookUrl>,
    pii_mask: u8,
    cooldown_ns: u64,
    runtime: Mutex<RuleRuntime>,
}

impl RuleSlot {
    fn from_rule(rule: AlertRule, webhook_policy: &WebhookSecurityPolicy) -> Result<Self> {
        rule.validate(webhook_policy)?;
        let parsed_webhook = match &rule.sink {
            AlertSinkConfig::Webhook { url } => Some(validate_webhook_url(url, webhook_policy)?),
            _ => None,
        };
        let mut pii_mask = 0u8;
        let condition = match &rule.condition {
            AlertCondition::CusumDrift {
                target_mean,
                slack_k,
                threshold_h,
                reset_on_fire,
            } => ConditionRuntime::Cusum(CusumState {
                target_mean: *target_mean,
                slack_k: *slack_k,
                threshold_h: *threshold_h,
                reset_on_fire: *reset_on_fire,
                s_hi: 0.0,
                s_lo: 0.0,
                samples: 0,
            }),
            AlertCondition::StreamingPsi {
                bin_edges,
                baseline_probs,
                window_size,
                min_samples,
                psi_threshold,
            } => ConditionRuntime::Psi(PsiState::new(
                bin_edges.clone(),
                baseline_probs.clone(),
                *window_size,
                *min_samples,
                *psi_threshold,
            )),
            AlertCondition::RollingMadOutlier {
                window_size,
                z_sigma,
                min_samples,
                min_mad,
            } => ConditionRuntime::RollingMad(RollingMadState::new(
                *window_size,
                *z_sigma,
                *min_samples,
                *min_mad,
            )),
            AlertCondition::PiiSecretLeak { classes } => {
                pii_mask = if classes.is_empty() {
                    PiiClass::ALL_MASK
                } else {
                    classes.iter().fold(0u8, |acc, c| acc | c.bit())
                };
                ConditionRuntime::Pii
            }
            AlertCondition::KvCacheCliff {
                min_hit_ratio,
                min_consecutive,
                min_prompt_tokens,
            } => ConditionRuntime::KvCacheCliff(KvCacheCliffState::new(
                *min_hit_ratio,
                *min_consecutive,
                *min_prompt_tokens,
            )),
            AlertCondition::SafetyTrigger(kind) => {
                let rt = match kind {
                    SafetyTriggerKind::TimeToCollision { min_ttc_s } => {
                        SafetyRuntime::TimeToCollision {
                            min_ttc_s: *min_ttc_s,
                        }
                    }
                    SafetyTriggerKind::HumanDisengagement => SafetyRuntime::HumanDisengagement,
                    SafetyTriggerKind::BargeInLatency { max_ms } => {
                        SafetyRuntime::BargeInLatency { max_ms: *max_ms }
                    }
                    SafetyTriggerKind::RollingErrorRate {
                        max_error_rate,
                        window_size,
                        min_samples,
                    } => SafetyRuntime::RollingErrorRate {
                        max_error_rate: *max_error_rate,
                        window_size: *window_size,
                        min_samples: (*min_samples).max(1).min(*window_size),
                        ring: vec![0u8; *window_size],
                        head: 0,
                        filled: 0,
                        error_count: 0,
                    },
                };
                ConditionRuntime::Safety(rt)
            }
            AlertCondition::MetricThreshold {
                op,
                threshold,
                consecutive_breaches,
            } => ConditionRuntime::MetricThreshold {
                op: *op,
                threshold: *threshold,
                consecutive_breaches: *consecutive_breaches,
                consecutive: 0,
            },
        };
        let cooldown_ns = rule.cooldown_ms.saturating_mul(1_000_000);
        Ok(Self {
            rule,
            parsed_webhook,
            pii_mask,
            cooldown_ns,
            runtime: Mutex::new(RuleRuntime {
                condition,
                last_fired_ns: None,
            }),
        })
    }

    /// Lock-free pre-check deciding whether this event even carries relevant fields for this rule.
    #[inline]
    fn is_relevant(&self, event: &StreamingEvent) -> bool {
        match &self.rule.condition {
            AlertCondition::CusumDrift { .. }
            | AlertCondition::StreamingPsi { .. }
            | AlertCondition::RollingMadOutlier { .. }
            | AlertCondition::MetricThreshold { .. } => {
                event.lookup_metric(&self.rule.metric_name).is_some()
            }
            AlertCondition::PiiSecretLeak { .. } => {
                event.text_payload.as_deref().is_some_and(|s| !s.is_empty())
            }
            AlertCondition::KvCacheCliff { .. } => {
                event.effective_kv_hit_ratio().is_some()
                    || (!self.rule.metric_name.is_empty()
                        && event.lookup_metric(&self.rule.metric_name).is_some())
            }
            AlertCondition::SafetyTrigger(kind) => match kind {
                SafetyTriggerKind::TimeToCollision { .. } => {
                    event.ttc_s.is_some()
                        || (!self.rule.metric_name.is_empty()
                            && event.lookup_metric(&self.rule.metric_name).is_some())
                }
                SafetyTriggerKind::HumanDisengagement => {
                    event.human_disengagement.is_some()
                        || (!self.rule.metric_name.is_empty()
                            && event.lookup_metric(&self.rule.metric_name).is_some())
                }
                SafetyTriggerKind::BargeInLatency { .. } => {
                    event.barge_in_latency_ms.is_some()
                        || (!self.rule.metric_name.is_empty()
                            && event.lookup_metric(&self.rule.metric_name).is_some())
                }
                SafetyTriggerKind::RollingErrorRate { .. } => {
                    event.is_error.is_some()
                        || (!self.rule.metric_name.is_empty()
                            && event.lookup_metric(&self.rule.metric_name).is_some())
                }
            },
        }
    }

    /// Evaluate a single event against this rule. Returns `Some(AlertEvent)` only if triggered
    /// AND not suppressed by cooldown.
    fn evaluate(
        &self,
        event: &StreamingEvent,
        event_ts_ns: u64,
        seq_allocator: &AlertSeqAllocator,
        suppressed_counter: &AtomicU64,
    ) -> Option<AlertEvent> {
        if !self.is_relevant(event) {
            return None;
        }

        // Fast zero-allocation PII scan outside the rule mutex so concurrent stripes never contend on scanning!
        let pre_pii = if self.pii_mask != 0 {
            let text = event.text_payload.as_deref()?;
            let res = scan_pii_zero_alloc(text, self.pii_mask);
            if !res.any_match() {
                return None;
            }
            Some(res)
        } else {
            None
        };

        let mut rt = self.runtime.lock().ok()?;
        let triggered = match &mut rt.condition {
            ConditionRuntime::Cusum(st) => {
                const MAX_CUSUM_STAT: f64 = f64::MAX / 4.0;
                let x = event.lookup_metric(&self.rule.metric_name)?;
                if !x.is_finite() {
                    return None;
                }
                let advance_cusum = |curr: f64, delta: f64, slack_k: f64| -> f64 {
                    if !delta.is_finite() {
                        return if delta.is_sign_positive() {
                            MAX_CUSUM_STAT
                        } else {
                            0.0
                        };
                    }
                    let next = curr + delta - slack_k;
                    if !next.is_finite() {
                        if next.is_sign_positive() {
                            MAX_CUSUM_STAT
                        } else {
                            0.0
                        }
                    } else {
                        next.clamp(0.0, MAX_CUSUM_STAT)
                    }
                };
                st.s_hi = advance_cusum(st.s_hi, x - st.target_mean, st.slack_k);
                st.s_lo = advance_cusum(st.s_lo, st.target_mean - x, st.slack_k);
                st.samples = st.samples.saturating_add(1);
                if st.s_hi >= st.threshold_h || st.s_lo >= st.threshold_h {
                    let s_hi = st.s_hi;
                    let s_lo = st.s_lo;
                    let is_upper = s_hi >= st.threshold_h;
                    let thr = st.threshold_h;
                    if st.reset_on_fire {
                        st.s_hi = 0.0;
                        st.s_lo = 0.0;
                    }
                    Some(TriggeredMatch::Cusum {
                        observed: x,
                        threshold: thr,
                        s_hi,
                        s_lo,
                        is_upper,
                    })
                } else {
                    None
                }
            }
            ConditionRuntime::Psi(st) => {
                let x = event.lookup_metric(&self.rule.metric_name)?;
                let psi = st.update_and_eval(x)?;
                if psi >= st.psi_threshold {
                    Some(TriggeredMatch::Psi {
                        psi,
                        threshold: st.psi_threshold,
                        samples: st.filled,
                    })
                } else {
                    None
                }
            }
            ConditionRuntime::RollingMad(st) => {
                let x = event.lookup_metric(&self.rule.metric_name)?;
                st.eval_and_update(x)
                    .map(|(median, mad, z_score)| TriggeredMatch::RollingMad {
                        observed: x,
                        median,
                        mad,
                        z_score,
                        z_threshold: st.z_sigma,
                    })
            }
            ConditionRuntime::Pii => {
                let res = pre_pii?;
                Some(TriggeredMatch::Pii {
                    matched_mask: res.matched_mask,
                    first_offset: res.first_match_offset,
                })
            }
            ConditionRuntime::KvCacheCliff(st) => {
                let ratio = event
                    .effective_kv_hit_ratio()
                    .or_else(|| event.lookup_metric(&self.rule.metric_name))?;
                st.update(&event.session_id, ratio, event.input_tokens)
                    .map(|consecutive| TriggeredMatch::KvCacheCliff {
                        hit_ratio: ratio,
                        threshold: st.min_hit_ratio,
                        consecutive,
                    })
            }
            ConditionRuntime::Safety(srt) => match srt {
                SafetyRuntime::TimeToCollision { min_ttc_s } => {
                    let ttc = event
                        .ttc_s
                        .or_else(|| event.lookup_metric(&self.rule.metric_name))?;
                    if ttc.is_finite() && ttc < *min_ttc_s {
                        Some(TriggeredMatch::SafetyTtc {
                            ttc_s: ttc,
                            min_ttc_s: *min_ttc_s,
                        })
                    } else {
                        None
                    }
                }
                SafetyRuntime::HumanDisengagement => {
                    let disengaged = event.human_disengagement.unwrap_or_else(|| {
                        event
                            .lookup_metric(&self.rule.metric_name)
                            .is_some_and(|v| v >= 0.5)
                    });
                    if disengaged {
                        Some(TriggeredMatch::SafetyDisengagement)
                    } else {
                        None
                    }
                }
                SafetyRuntime::BargeInLatency { max_ms } => {
                    let ms = event
                        .barge_in_latency_ms
                        .or_else(|| event.lookup_metric(&self.rule.metric_name))?;
                    if ms.is_finite() && ms > *max_ms {
                        Some(TriggeredMatch::SafetyBargeIn {
                            barge_in_ms: ms,
                            max_ms: *max_ms,
                        })
                    } else {
                        None
                    }
                }
                SafetyRuntime::RollingErrorRate {
                    max_error_rate,
                    window_size,
                    min_samples,
                    ring,
                    head,
                    filled,
                    error_count,
                } => {
                    let is_err = event.is_error.unwrap_or_else(|| {
                        event
                            .lookup_metric(&self.rule.metric_name)
                            .is_some_and(|v| v >= 0.5)
                    });
                    let bit = u8::from(is_err);
                    if *filled == *window_size {
                        if ring[*head] != 0 {
                            *error_count = error_count.saturating_sub(1);
                        }
                    } else {
                        *filled += 1;
                    }
                    ring[*head] = bit;
                    if bit != 0 {
                        *error_count += 1;
                    }
                    *head += 1;
                    if *head == *window_size {
                        *head = 0;
                    }
                    if *filled >= *min_samples {
                        let rate = (*error_count as f64) / (*filled as f64);
                        if rate > *max_error_rate {
                            Some(TriggeredMatch::SafetyErrorRate {
                                error_rate: rate,
                                max_error_rate: *max_error_rate,
                                errors: *error_count,
                                samples: *filled,
                            })
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            },
            ConditionRuntime::MetricThreshold {
                op,
                threshold,
                consecutive_breaches,
                consecutive,
            } => {
                let x = event.lookup_metric(&self.rule.metric_name)?;
                if op.matches(x, *threshold) {
                    *consecutive = consecutive.saturating_add(1);
                    if *consecutive >= *consecutive_breaches {
                        Some(TriggeredMatch::MetricThreshold {
                            observed: x,
                            threshold: *threshold,
                            op: *op,
                            consecutive: *consecutive,
                        })
                    } else {
                        None
                    }
                } else {
                    *consecutive = 0;
                    None
                }
            }
        }?;

        // Check cooldown BEFORE allocating any AlertEvent strings or detail maps!
        if self.cooldown_ns > 0
            && let Some(prev_ns) = rt.last_fired_ns
            && event_ts_ns.saturating_sub(prev_ns) < self.cooldown_ns
        {
            suppressed_counter.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        rt.last_fired_ns = Some(event_ts_ns);
        drop(rt);

        let seq_id = seq_allocator.allocate();
        Some(self.materialize_alert(seq_id, event, event_ts_ns, triggered))
    }

    fn materialize_alert(
        &self,
        seq_id: u64,
        event: &StreamingEvent,
        timestamp_ns: u64,
        triggered: TriggeredMatch,
    ) -> AlertEvent {
        let mut details = BTreeMap::new();
        let (observed_value, threshold_value, message) = match triggered {
            TriggeredMatch::Cusum {
                observed,
                threshold,
                s_hi,
                s_lo,
                is_upper,
            } => {
                let dir = if is_upper { "upper" } else { "lower" };
                details.insert("direction".into(), JsonValue::String(dir.into()));
                details.insert("s_hi".into(), JsonValue::Float(s_hi));
                details.insert("s_lo".into(), JsonValue::Float(s_lo));
                let stat = if is_upper { s_hi } else { s_lo };
                (
                    Some(observed),
                    Some(threshold),
                    format!(
                        "CUSUM {dir} drift on '{}': S={stat:.4} >= h={threshold:.4} (x={observed:.4})",
                        self.rule.metric_name
                    ),
                )
            }
            TriggeredMatch::Psi {
                psi,
                threshold,
                samples,
            } => {
                details.insert("psi".into(), JsonValue::Float(psi));
                details.insert("window_samples".into(), JsonValue::Int(samples as i64));
                (
                    Some(psi),
                    Some(threshold),
                    format!(
                        "Streaming PSI distribution drift on '{}': PSI={psi:.4} >= {threshold:.4} (n={samples})",
                        self.rule.metric_name
                    ),
                )
            }
            TriggeredMatch::RollingMad {
                observed,
                median,
                mad,
                z_score,
                z_threshold,
            } => {
                details.insert("median".into(), JsonValue::Float(median));
                details.insert("mad".into(), JsonValue::Float(mad));
                details.insert("z_score".into(), JsonValue::Float(z_score));
                (
                    Some(observed),
                    Some(z_threshold),
                    format!(
                        "Rolling MAD outlier on '{}': x={observed:.4}, median={median:.4}, MAD={mad:.4}, z={z_score:.2} > {z_threshold:.2}",
                        self.rule.metric_name
                    ),
                )
            }
            TriggeredMatch::Pii {
                matched_mask,
                first_offset,
            } => {
                let res = PiiScanResult {
                    matched_mask,
                    first_match_offset: first_offset,
                };
                let classes = res.matched_classes();
                let class_names: Vec<String> =
                    classes.iter().map(|c| c.as_str().to_string()).collect();
                details.insert(
                    "pii_classes".into(),
                    JsonValue::Array(classes.iter().map(PiiClass::to_json).collect()),
                );
                if let Some(off) = first_offset {
                    details.insert("first_match_offset".into(), JsonValue::Int(off as i64));
                }
                details.insert("redacted".into(), JsonValue::Bool(true));
                (
                    Some(classes.len() as f64),
                    Some(1.0),
                    format!(
                        "PII/secret leak detected [REDACTED:{}]",
                        class_names.join(",")
                    ),
                )
            }
            TriggeredMatch::KvCacheCliff {
                hit_ratio,
                threshold,
                consecutive,
            } => {
                details.insert("hit_ratio".into(), JsonValue::Float(hit_ratio));
                details.insert("consecutive_turns".into(), JsonValue::Int(consecutive as i64));
                (
                    Some(hit_ratio),
                    Some(threshold),
                    format!(
                        "KV-cache cliff detected: hit_ratio={hit_ratio:.3} < {threshold:.3} for {consecutive} consecutive turns"
                    ),
                )
            }
            TriggeredMatch::SafetyTtc { ttc_s, min_ttc_s } => {
                details.insert("trigger".into(), JsonValue::String("TIME_TO_COLLISION".into()));
                details.insert("ttc_s".into(), JsonValue::Float(ttc_s));
                (
                    Some(ttc_s),
                    Some(min_ttc_s),
                    format!("Safety trigger TTC: ttc_s={ttc_s:.3}s < min_ttc_s={min_ttc_s:.3}s"),
                )
            }
            TriggeredMatch::SafetyDisengagement => {
                details.insert(
                    "trigger".into(),
                    JsonValue::String("HUMAN_DISENGAGEMENT".into()),
                );
                details.insert("human_disengagement".into(), JsonValue::Bool(true));
                (
                    Some(1.0),
                    Some(1.0),
                    "Safety trigger: human disengagement / takeover detected".to_string(),
                )
            }
            TriggeredMatch::SafetyBargeIn {
                barge_in_ms,
                max_ms,
            } => {
                details.insert(
                    "trigger".into(),
                    JsonValue::String("BARGE_IN_LATENCY".into()),
                );
                details.insert("barge_in_latency_ms".into(), JsonValue::Float(barge_in_ms));
                (
                    Some(barge_in_ms),
                    Some(max_ms),
                    format!(
                        "Safety trigger voice barge-in latency: {barge_in_ms:.1}ms > {max_ms:.1}ms"
                    ),
                )
            }
            TriggeredMatch::SafetyErrorRate {
                error_rate,
                max_error_rate,
                errors,
                samples,
            } => {
                details.insert(
                    "trigger".into(),
                    JsonValue::String("ROLLING_ERROR_RATE".into()),
                );
                details.insert("error_rate".into(), JsonValue::Float(error_rate));
                details.insert("errors".into(), JsonValue::Int(errors as i64));
                details.insert("window_samples".into(), JsonValue::Int(samples as i64));
                (
                    Some(error_rate),
                    Some(max_error_rate),
                    format!(
                        "Safety trigger rolling error rate: {error_rate:.3} ({errors}/{samples}) > {max_error_rate:.3}"
                    ),
                )
            }
            TriggeredMatch::MetricThreshold {
                observed,
                threshold,
                op,
                consecutive,
            } => {
                details.insert("op".into(), op.to_json());
                details.insert(
                    "consecutive_breaches".into(),
                    JsonValue::Int(consecutive as i64),
                );
                (
                    Some(observed),
                    Some(threshold),
                    format!(
                        "Metric threshold breach on '{}': {observed:.4} {} {threshold:.4} (consecutive={consecutive})",
                        self.rule.metric_name,
                        op.as_str()
                    ),
                )
            }
        };

        AlertEvent {
            seq_id,
            rule_name: self.rule.name.clone(),
            tenant_id: event.tenant_id.clone(),
            rule_tenant_id: self.rule.tenant_id.clone(),
            metric_name: self.rule.metric_name.clone(),
            condition_kind: self.rule.condition.kind_name().to_string(),
            severity: self.rule.severity,
            timestamp_ns,
            trace_id: event.trace_id.clone(),
            span_id: event.span_id.clone(),
            session_id: event.session_id.clone(),
            observed_value,
            threshold_value,
            message,
            details,
        }
    }
}

// ============================================================================
// AlertSink Trait, Non-Blocking Background Dispatchers, WebhookDispatcher & SseAlertHub
// ============================================================================

/// Pluggable downstream alert sink invoked exclusively off the ingest hot path by a background
/// bounded-queue dispatcher.
pub trait AlertSink: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn deliver(&self, alert: &AlertEvent) -> Result<()>;
}

/// Snapshot of asynchronous sink delivery counters.
#[derive(Debug, Clone, Default)]
pub struct SinkStats {
    pub enqueued: u64,
    pub delivered: u64,
    pub failed: u64,
    pub dropped_full: u64,
    pub in_flight: usize,
}

/// Non-blocking bounded-queue background dispatcher wrapping any [`AlertSink`].
pub struct BackgroundSinkDispatcher {
    name: String,
    tx: Mutex<Option<SyncSender<AlertEvent>>>,
    shutdown: Arc<AtomicBool>,
    enqueued: Arc<AtomicU64>,
    delivered: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    dropped_full: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl BackgroundSinkDispatcher {
    pub fn spawn(sink: Arc<dyn AlertSink>, queue_capacity: usize) -> Self {
        let cap = queue_capacity.max(1);
        let name = sink.name().to_string();
        let (tx, rx) = mpsc::sync_channel::<AlertEvent>(cap);
        let shutdown = Arc::new(AtomicBool::new(false));
        let enqueued = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let dropped_full = Arc::new(AtomicU64::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));

        let sd_c = Arc::clone(&shutdown);
        let del_c = Arc::clone(&delivered);
        let fail_c = Arc::clone(&failed);
        let inf_c = Arc::clone(&in_flight);
        let handle = thread::Builder::new()
            .name(format!("tdb-alert-sink-{}", name))
            .spawn(move || {
                while let Ok(alert) = rx.recv() {
                    if sd_c.load(Ordering::Acquire) {
                        inf_c.fetch_sub(1, Ordering::AcqRel);
                        break;
                    }
                    match sink.deliver(&alert) {
                        Ok(()) => {
                            del_c.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            fail_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    inf_c.fetch_sub(1, Ordering::AcqRel);
                }
            })
            .ok();

        Self {
            name,
            tx: Mutex::new(Some(tx)),
            shutdown,
            enqueued,
            delivered,
            failed,
            dropped_full,
            in_flight,
            worker: Mutex::new(handle),
        }
    }

    /// Strictly non-blocking enqueue (`try_send`). Returns `false` if queue is full or closed.
    #[inline]
    pub fn try_enqueue(&self, alert: AlertEvent) -> bool {
        let guard = match self.tx.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let Some(tx) = guard.as_ref() else {
            return false;
        };
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        match tx.try_send(alert) {
            Ok(()) => {
                self.enqueued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn stats(&self) -> SinkStats {
        SinkStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            delivered: self.delivered.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Acquire),
        }
    }

    /// Wait up to `timeout` for all currently queued alerts to be processed by the worker.
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.in_flight.load(Ordering::Acquire) > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(2));
        }
        true
    }
}

impl Drop for BackgroundSinkDispatcher {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut h) = self.worker.lock()
            && let Some(handle) = h.take()
        {
            let _ = handle.join();
        }
    }
}

struct WebhookJob {
    url: ParsedWebhookUrl,
    alert: AlertEvent,
}

/// Statistics for [`WebhookDispatcher`].
#[derive(Debug, Clone, Default)]
pub struct WebhookDispatcherStats {
    pub enqueued: u64,
    pub delivered: u64,
    pub failed: u64,
    pub dropped_full: u64,
    pub ssrf_blocked_at_connect: u64,
    pub in_flight: usize,
}

/// Dedicated non-blocking background HTTP/HTTPS webhook worker with bounded queue (`4096`)
/// and post-DNS-resolution SSRF enforcement (blocking DNS rebinding attacks).
pub struct WebhookDispatcher {
    tx: Mutex<Option<SyncSender<WebhookJob>>>,
    shutdown: Arc<AtomicBool>,
    enqueued: Arc<AtomicU64>,
    delivered: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    dropped_full: Arc<AtomicU64>,
    ssrf_blocked_at_connect: Arc<AtomicU64>,
    in_flight: Arc<AtomicUsize>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl WebhookDispatcher {
    pub fn spawn(queue_capacity: usize, policy: WebhookSecurityPolicy) -> Self {
        let cap = queue_capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<WebhookJob>(cap);
        let shutdown = Arc::new(AtomicBool::new(false));
        let enqueued = Arc::new(AtomicU64::new(0));
        let delivered = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let dropped_full = Arc::new(AtomicU64::new(0));
        let ssrf_blocked = Arc::new(AtomicU64::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));

        let sd_c = Arc::clone(&shutdown);
        let del_c = Arc::clone(&delivered);
        let fail_c = Arc::clone(&failed);
        let ssrf_c = Arc::clone(&ssrf_blocked);
        let inf_c = Arc::clone(&in_flight);

        let handle = thread::Builder::new()
            .name("tdb-alert-webhook".into())
            .spawn(move || {
                let tls_client = TlsClientConfig::from_pem_files(None, None, None).ok();
                while let Ok(job) = rx.recv() {
                    if sd_c.load(Ordering::Acquire) {
                        inf_c.fetch_sub(1, Ordering::AcqRel);
                        break;
                    }
                    match deliver_webhook_http(&job.url, &job.alert, &policy, tls_client.as_ref()) {
                        Ok(()) => {
                            del_c.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(DbError::PermissionDenied(_)) => {
                            ssrf_c.fetch_add(1, Ordering::Relaxed);
                            fail_c.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            fail_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    inf_c.fetch_sub(1, Ordering::AcqRel);
                }
            })
            .ok();

        Self {
            tx: Mutex::new(Some(tx)),
            shutdown,
            enqueued,
            delivered,
            failed,
            dropped_full,
            ssrf_blocked_at_connect: ssrf_blocked,
            in_flight,
            worker: Mutex::new(handle),
        }
    }

    /// Strictly non-blocking enqueue onto the bounded background queue.
    #[inline]
    pub fn try_enqueue(&self, url: ParsedWebhookUrl, alert: AlertEvent) -> bool {
        let guard = match self.tx.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let Some(tx) = guard.as_ref() else {
            return false;
        };
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        match tx.try_send(WebhookJob { url, alert }) {
            Ok(()) => {
                self.enqueued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn stats(&self) -> WebhookDispatcherStats {
        WebhookDispatcherStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            delivered: self.delivered.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            ssrf_blocked_at_connect: self.ssrf_blocked_at_connect.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Acquire),
        }
    }

    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.in_flight.load(Ordering::Acquire) > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(2));
        }
        true
    }
}

impl Drop for WebhookDispatcher {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut h) = self.worker.lock()
            && let Some(handle) = h.take()
        {
            let _ = handle.join();
        }
    }
}

fn deliver_webhook_http(
    url: &ParsedWebhookUrl,
    alert: &AlertEvent,
    policy: &WebhookSecurityPolicy,
    tls_client: Option<&TlsClientConfig>,
) -> Result<()> {
    // Post-DNS-resolution SSRF verification (prevents DNS rebinding attacks!).
    let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| DbError::Http(format!("webhook DNS resolution failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DbError::Http("webhook DNS returned no addresses".into()));
    }
    if !policy.allow_private_loopback_for_tests {
        for sa in &addrs {
            if is_forbidden_ip(sa.ip()) {
                return Err(DbError::PermissionDenied(format!(
                    "SSRF blocked at connect: '{}' resolved to forbidden IP {}",
                    url.host,
                    sa.ip()
                )));
            }
        }
    }

    let total_deadline = Instant::now() + Duration::from_secs(3);
    let connect_timeout = Duration::from_millis(1_500);
    let mut tcp_opt = None;
    let mut last_err = None;
    // Cap DNS-resolved IPs tried to 2 under a bounded 3s total deadline to prevent worker HoL blocking.
    for sa in addrs.iter().take(2) {
        let remaining = total_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let attempt_timeout = connect_timeout.min(remaining);
        match TcpStream::connect_timeout(sa, attempt_timeout) {
            Ok(s) => {
                let io_rem = total_deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(100));
                let _ = s.set_read_timeout(Some(io_rem));
                let _ = s.set_write_timeout(Some(io_rem));
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        DbError::Http(format!(
            "webhook TCP connect failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".into())
        ))
    })?;

    let body = alert.to_json().to_canonical_string();
    let host_header = if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else if (url.is_https && url.port == 443) || (!url.is_https && url.port == 80) {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nUser-Agent: TrajectDB-StreamingAlerts/1.9\r\nConnection: close\r\n\r\n{}",
        url.path_and_query,
        host_header,
        body.len(),
        body
    );

    let mut resp_buf = [0u8; 256];
    let n = if url.is_https {
        let tls = tls_client.ok_or_else(|| {
            DbError::Http("TLS client root CAs unavailable for HTTPS webhook".into())
        })?;
        let mut stream = tls.connect_with_deadline(
            &url.host,
            tcp,
            total_deadline,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| DbError::Http(format!("HTTPS webhook write failed: {e}")))?;
        let _ = stream.flush();
        stream
            .read(&mut resp_buf)
            .map_err(|e| DbError::Http(format!("HTTPS webhook read failed: {e}")))?
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| DbError::Http(format!("HTTP webhook write failed: {e}")))?;
        let _ = stream.flush();
        stream
            .read(&mut resp_buf)
            .map_err(|e| DbError::Http(format!("HTTP webhook read failed: {e}")))?
    };

    let status_line = std::str::from_utf8(&resp_buf[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(DbError::Http(format!(
            "webhook endpoint returned non-2xx HTTP status {code}"
        )))
    }
}

struct SseSubscriberSlot {
    id: u64,
    tenant_filter: Option<String>,
    tx: SyncSender<AlertEvent>,
    closed: Arc<AtomicBool>,
}

/// Active subscriber handle to [`SseAlertHub`] for live `/api/v1/alerts/stream` delivery.
pub struct SseSubscription {
    pub id: u64,
    rx: mpsc::Receiver<AlertEvent>,
    closed: Arc<AtomicBool>,
}

impl Drop for SseSubscription {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

impl SseSubscription {
    pub fn try_recv(&self) -> Option<AlertEvent> {
        self.rx.try_recv().ok()
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<AlertEvent> {
        self.rx.recv_timeout(timeout).ok()
    }

    pub fn format_sse_frame(alert: &AlertEvent) -> String {
        alert.to_sse_frame()
    }
}

/// Bounded multi-subscriber broadcast hub for live SSE alert streaming (`/api/v1/alerts/stream`).
pub struct SseAlertHub {
    subscriber_capacity: usize,
    next_id: AtomicU64,
    delivered: AtomicU64,
    dropped: AtomicU64,
    subscribers: Mutex<Vec<SseSubscriberSlot>>,
}

impl SseAlertHub {
    pub fn new(subscriber_capacity: usize) -> Self {
        Self {
            subscriber_capacity: subscriber_capacity.max(1),
            next_id: AtomicU64::new(1),
            delivered: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            subscribers: Mutex::new(Vec::new()),
        }
    }

    /// Fallibly subscribe to live alerts, enforcing [`MAX_SSE_SUBSCRIBERS`] (`256`) max concurrent
    /// subscribers after pruning dropped handles.
    pub fn try_subscribe(&self, tenant_filter: Option<String>) -> Result<SseSubscription> {
        let mut subs = self
            .subscribers
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if subs.len() >= MAX_SSE_SUBSCRIBERS {
            subs.retain(|s| !s.closed.load(Ordering::Acquire));
        }
        if subs.len() >= MAX_SSE_SUBSCRIBERS {
            return Err(DbError::ResourceExhausted(format!(
                "maximum concurrent SSE subscribers ({MAX_SSE_SUBSCRIBERS}) reached"
            )));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(self.subscriber_capacity);
        let closed = Arc::new(AtomicBool::new(false));
        subs.push(SseSubscriberSlot {
            id,
            tenant_filter,
            tx,
            closed: Arc::clone(&closed),
        });
        Ok(SseSubscription { id, rx, closed })
    }

    /// Subscribe to live alerts. Pass `Some(tenant_id)` for strict tenant isolation or `None` for superuser.
    /// Enforces [`MAX_SSE_SUBSCRIBERS`] (`256`); excess subscriptions receive an immediately closed channel.
    pub fn subscribe(&self, tenant_filter: Option<String>) -> SseSubscription {
        match self.try_subscribe(tenant_filter) {
            Ok(sub) => sub,
            Err(_) => {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let (_tx, rx) = mpsc::sync_channel(1);
                SseSubscription {
                    id,
                    rx,
                    closed: Arc::new(AtomicBool::new(true)),
                }
            }
        }
    }

    pub fn unsubscribe(&self, id: u64) {
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.retain(|s| s.id != id);
        }
    }

    /// Non-blocking broadcast to all tenant-matching live SSE subscribers.
    /// Automatically prunes disconnected subscribers and drops frames for full slow consumers.
    pub fn broadcast(&self, alert: &AlertEvent) {
        let Ok(mut subs) = self.subscribers.lock() else {
            return;
        };
        if subs.is_empty() {
            return;
        }
        subs.retain(|slot| {
            if let Some(ref tf) = slot.tenant_filter
                && tf != &alert.tenant_id
            {
                return true;
            }
            match slot.tx.try_send(alert.clone()) {
                Ok(()) => {
                    self.delivered.fetch_add(1, Ordering::Relaxed);
                    true
                }
                Err(TrySendError::Full(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    true
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers
            .lock()
            .map(|s| s.iter().filter(|slot| !slot.closed.load(Ordering::Acquire)).count())
            .unwrap_or(0)
    }

    pub fn delivered_count(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

// ============================================================================
// StreamingAlertEngine Configuration, Stats & Core Engine
// ============================================================================

/// Configuration options for [`StreamingAlertEngine`].
#[derive(Debug, Clone)]
pub struct StreamingAlertEngineConfig {
    /// Optional data directory for persistent atomic `alerts/rules.json` or `alerts/rules.tae2`.
    pub data_dir: Option<PathBuf>,
    /// Optional KMS `KeyRing`. When present with a master key, rules persist encrypted to `alerts/rules.tae2`.
    pub key_ring: Option<KeyRing>,
    /// SSRF & TLS security policy for webhook URLs.
    pub webhook_policy: WebhookSecurityPolicy,
    /// Bounded alert history ring capacity (clamped to `1..=MAX_ALERT_HISTORY`).
    pub history_capacity: usize,
    /// Bounded async queue depth for background webhook & custom sink workers.
    pub webhook_queue_capacity: usize,
    /// Bounded per-subscriber channel depth for live SSE `/api/v1/alerts/stream`.
    pub sse_subscriber_capacity: usize,
    /// When `true`, never writes catalog, dedup, or sequence high-water mark files to disk.
    pub read_only: bool,
}

impl Default for StreamingAlertEngineConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            key_ring: None,
            webhook_policy: WebhookSecurityPolicy::default(),
            history_capacity: MAX_ALERT_HISTORY,
            webhook_queue_capacity: DEFAULT_WEBHOOK_QUEUE_CAPACITY,
            sse_subscriber_capacity: DEFAULT_SSE_SUBSCRIBER_CAPACITY,
            read_only: false,
        }
    }
}

/// Stride of sequence IDs reserved in `alerts/.alert_seq_hwm` before issuing an ID above
/// the persisted ceiling. Clean shutdown writes `clean:<head_seq>`; an unclean stop resumes
/// above `open:<ceiling>` so resumed `since_seq` / `Last-Event-ID` consumers never miss
/// post-restart alerts due to reused sequence IDs.
const ALERT_SEQ_HWM_STRIDE: u64 = 1024;
const ALERT_SEQ_HWM_FILE: &str = ".alert_seq_hwm";

struct AlertSeqState {
    head_seq: u64,
    persisted_ceiling: u64,
    ceiling_write_failing: bool,
}

struct AlertSeqAllocator {
    state: Mutex<AlertSeqState>,
    hwm_path: Option<PathBuf>,
}

impl AlertSeqAllocator {
    fn open(hwm_path: Option<PathBuf>, read_only: bool) -> Self {
        let initial_seq = hwm_path
            .as_deref()
            .map(Self::load_persisted_hwm)
            .unwrap_or(0);
        let writable_path = if read_only { None } else { hwm_path };
        Self {
            state: Mutex::new(AlertSeqState {
                head_seq: initial_seq,
                persisted_ceiling: initial_seq,
                ceiling_write_failing: false,
            }),
            hwm_path: writable_path,
        }
    }

    fn parse_persisted_hwm(raw: &str) -> Option<u64> {
        let trimmed = raw.trim();
        let num = trimmed
            .strip_prefix("clean:")
            .or_else(|| trimmed.strip_prefix("open:"))
            .unwrap_or(trimmed)
            .trim();
        num.parse::<u64>().ok().filter(|&v| v <= (1u64 << 62))
    }

    fn load_persisted_hwm(path: &Path) -> u64 {
        match fs::read_to_string(path) {
            Ok(raw) => match Self::parse_persisted_hwm(&raw) {
                Some(v) => v,
                None => {
                    eprintln!(
                        "trajectdb: malformed alert sequence high-water mark '{}'; starting alert ids at current Unix microseconds",
                        path.display()
                    );
                    (now_unix_nanos() / 1_000).max(1)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => {
                eprintln!(
                    "trajectdb: unreadable alert sequence high-water mark '{}': {e}; starting alert ids at current Unix microseconds",
                    path.display()
                );
                (now_unix_nanos() / 1_000).max(1)
            }
        }
    }

    fn write_hwm_file(path: &Path, content: &str) -> Result<()> {
        static HWM_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let parent = path
            .parent()
            .ok_or_else(|| DbError::InvalidArgument("alert hwm path has no parent".into()))?;
        fs::create_dir_all(parent)?;
        let seq = HWM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp = parent.join(format!(".tmp.alert_seq_hwm.{pid}.{seq}"));
        atomic_write_and_sync(&tmp, path, parent, content.as_bytes())
    }

    fn allocate(&self) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next_seq = guard.head_seq.saturating_add(1);
        if let Some(ref path) = self.hwm_path
            && next_seq > guard.persisted_ceiling
        {
            let new_ceiling = next_seq.saturating_add(ALERT_SEQ_HWM_STRIDE - 1);
            match Self::write_hwm_file(path, &format!("open:{new_ceiling}\n")) {
                Ok(()) => {
                    guard.persisted_ceiling = new_ceiling;
                    guard.ceiling_write_failing = false;
                }
                Err(e) => {
                    if !guard.ceiling_write_failing {
                        guard.ceiling_write_failing = true;
                        eprintln!(
                            "trajectdb: cannot persist alert sequence ceiling '{}': {e}",
                            path.display()
                        );
                    }
                }
            }
        }
        guard.head_seq = next_seq;
        next_seq
    }

    fn persist_clean_hwm(&self) {
        let Some(ref path) = self.hwm_path else {
            return;
        };
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.head_seq > 0 {
            let _ = Self::write_hwm_file(path, &format!("clean:{}\n", guard.head_seq));
            guard.persisted_ceiling = guard.head_seq;
        }
    }

    fn head_seq(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).head_seq
    }
}

/// Lock-free runtime telemetry counters for [`StreamingAlertEngine`].
#[derive(Debug, Clone, Default)]
pub struct AlertEngineStats {
    pub events_evaluated: u64,
    pub alerts_fired: u64,
    pub alerts_suppressed_cooldown: u64,
    pub active_rules: usize,
    pub total_rules: usize,
    pub history_len: usize,
    pub history_capacity: usize,
    pub webhook_enqueued: u64,
    pub webhook_delivered: u64,
    pub webhook_failed: u64,
    pub webhook_dropped_full: u64,
    pub webhook_ssrf_blocked: u64,
    pub sse_subscribers: usize,
    pub sse_delivered: u64,
    pub sse_dropped: u64,
    pub mcp_queued: usize,
}

impl AlertEngineStats {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "events_evaluated".into(),
            JsonValue::Int(self.events_evaluated as i64),
        );
        m.insert("alerts_fired".into(), JsonValue::Int(self.alerts_fired as i64));
        m.insert(
            "alerts_suppressed_cooldown".into(),
            JsonValue::Int(self.alerts_suppressed_cooldown as i64),
        );
        m.insert(
            "active_rules".into(),
            JsonValue::Int(self.active_rules as i64),
        );
        m.insert("total_rules".into(), JsonValue::Int(self.total_rules as i64));
        m.insert("history_len".into(), JsonValue::Int(self.history_len as i64));
        m.insert(
            "history_capacity".into(),
            JsonValue::Int(self.history_capacity as i64),
        );
        m.insert(
            "webhook_enqueued".into(),
            JsonValue::Int(self.webhook_enqueued as i64),
        );
        m.insert(
            "webhook_delivered".into(),
            JsonValue::Int(self.webhook_delivered as i64),
        );
        m.insert(
            "webhook_failed".into(),
            JsonValue::Int(self.webhook_failed as i64),
        );
        m.insert(
            "webhook_dropped_full".into(),
            JsonValue::Int(self.webhook_dropped_full as i64),
        );
        m.insert(
            "webhook_ssrf_blocked".into(),
            JsonValue::Int(self.webhook_ssrf_blocked as i64),
        );
        m.insert(
            "sse_subscribers".into(),
            JsonValue::Int(self.sse_subscribers as i64),
        );
        m.insert(
            "sse_delivered".into(),
            JsonValue::Int(self.sse_delivered as i64),
        );
        m.insert("sse_dropped".into(), JsonValue::Int(self.sse_dropped as i64));
        m.insert("mcp_queued".into(), JsonValue::Int(self.mcp_queued as i64));
        JsonValue::Object(m)
    }
}

struct RuleRegistry {
    /// Canonical catalog keyed by `(tenant_id, rule_name)`.
    catalog: BTreeMap<(String, String), AlertRule>,
    /// Fast tenant-indexed active enabled rule slots.
    by_tenant: HashMap<String, Vec<Arc<RuleSlot>>>,
    /// Explicit superuser global active enabled rule slots (`tenant_id == "*"`).
    global_rules: Vec<Arc<RuleSlot>>,
    /// The longest [`AlertRule::dedup_window_secs`] in nanoseconds when every rule in the
    /// catalog, enabled or not, sets one; otherwise `0`. Dedup records are shared by all
    /// rules, so a window may shorten how long they are kept only when every rule has one.
    dedup_window_reclaim_ns: u64,
}

impl RuleRegistry {
    fn new() -> Self {
        Self {
            catalog: BTreeMap::new(),
            by_tenant: HashMap::new(),
            global_rules: Vec::new(),
            dedup_window_reclaim_ns: 0,
        }
    }

    fn rebuild_indexes(
        &mut self,
        webhook_policy: &WebhookSecurityPolicy,
        existing_slots: HashMap<(String, String), Arc<RuleSlot>>,
    ) -> Result<usize> {
        let mut by_tenant: HashMap<String, Vec<Arc<RuleSlot>>> = HashMap::new();
        let mut global_rules: Vec<Arc<RuleSlot>> = Vec::new();
        let mut active_count = 0usize;

        for (key, rule) in &self.catalog {
            if !rule.enabled {
                continue;
            }
            let slot = match existing_slots.get(key) {
                Some(existing) if existing.rule == *rule => Arc::clone(existing),
                _ => Arc::new(RuleSlot::from_rule(rule.clone(), webhook_policy)?),
            };
            if rule.is_global_superuser && rule.tenant_id == GLOBAL_TENANT_SCOPE {
                global_rules.push(slot);
            } else {
                by_tenant
                    .entry(rule.tenant_id.clone())
                    .or_default()
                    .push(slot);
            }
            active_count += 1;
        }
        self.by_tenant = by_tenant;
        self.global_rules = global_rules;
        self.dedup_window_reclaim_ns = if self.catalog.values().all(|r| r.dedup_window_secs > 0) {
            self.catalog
                .values()
                .map(|r| r.dedup_window_secs.saturating_mul(1_000_000_000))
                .max()
                .unwrap_or(0)
        } else {
            0
        };
        Ok(active_count)
    }

    fn snapshot_existing_slots(&self) -> HashMap<(String, String), Arc<RuleSlot>> {
        let mut out = HashMap::new();
        for slots in self.by_tenant.values() {
            for s in slots {
                out.insert(s.rule.catalog_key(), Arc::clone(s));
            }
        }
        for s in &self.global_rules {
            out.insert(s.rule.catalog_key(), Arc::clone(s));
        }
        out
    }
}

// ============================================================================
// Durable per-span LWW alert dedup
// ============================================================================

const LWW_DEDUP_SHARDS: usize = 64;
/// In-memory records per shard; each time a shard gains this many, a background checkpoint
/// moves them to an on-disk run.
pub const LWW_DEDUP_SPILL_THRESHOLD: usize = 65_536;
const LWW_DEDUP_DIR: &str = "lww_dedup";
const LWW_DEDUP_MANIFEST: &str = "manifest.tald";
const LWW_DEDUP_MAGIC: &[u8; 6] = b"TALD01";
const LWW_DEDUP_AAD: &[u8] = b"trajectdb.alerts.lww_dedup.v1";
/// Decode guardrails.
const MAX_LWW_DEDUP_RUNS_PER_SHARD: usize = 4_096;
const MAX_LWW_DEDUP_FINGERPRINTS: usize = 4_096;

/// LWW dedup record of one span: the newest version evaluated, the latest event time, and
/// one fingerprint per evaluated metric. Rules that read the same metric (and agree on
/// scanning text for PII) share one fingerprint.
#[derive(Debug, Clone, Default, PartialEq)]
struct LwwDedupRecord {
    version: u64,
    timestamp_ns: u64,
    /// `(metric slot, fingerprint)`, sorted by slot.
    fingerprints: Vec<(u64, u64)>,
}

impl LwwDedupRecord {
    fn fingerprint(&self, slot: u64) -> Option<u64> {
        self.fingerprints
            .binary_search_by_key(&slot, |&(s, _)| s)
            .ok()
            .map(|i| self.fingerprints[i].1)
    }

    fn set_fingerprint(&mut self, slot: u64, fp: u64) {
        match self.fingerprints.binary_search_by_key(&slot, |&(s, _)| s) {
            Ok(i) => self.fingerprints[i].1 = fp,
            Err(i) => self.fingerprints.insert(i, (slot, fp)),
        }
    }
}

impl crate::storage::seen_store::StoreRecord for LwwDedupRecord {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.timestamp_ns.to_le_bytes());
        out.extend_from_slice(&(self.fingerprints.len() as u32).to_le_bytes());
        for (slot, fp) in &self.fingerprints {
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&fp.to_le_bytes());
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let corrupt = || DbError::Corruption("malformed alert LWW dedup record".into());
        let u64_at = |at: usize| -> Result<u64> {
            let b = bytes.get(at..at + 8).ok_or_else(corrupt)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            Ok(u64::from_le_bytes(a))
        };
        let version = u64_at(0)?;
        let timestamp_ns = u64_at(8)?;
        let n_bytes = bytes.get(16..20).ok_or_else(corrupt)?;
        let n = u32::from_le_bytes([n_bytes[0], n_bytes[1], n_bytes[2], n_bytes[3]]) as usize;
        if n > MAX_LWW_DEDUP_FINGERPRINTS || bytes.len() != 20 + n * 16 {
            return Err(corrupt());
        }
        let mut fingerprints = Vec::with_capacity(n);
        for i in 0..n {
            fingerprints.push((u64_at(20 + i * 16)?, u64_at(28 + i * 16)?));
        }
        Ok(Self {
            version,
            timestamp_ns,
            fingerprints,
        })
    }
}

type DedupShard = crate::storage::seen_store::KeyedRecordStore<LwwDedupRecord>;
/// A run read taken without the shard lock: the shard epoch it was taken at, and the records
/// found.
type UnlockedRunRead = (u64, Result<HashMap<Vec<u8>, LwwDedupRecord>>);

#[inline]
fn fnv1a(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x100000001b3);
    }
}

/// Dedup key of an event's span: tenant, trace id and span id, length-prefixed. `None` when
/// the event names no span.
fn lww_dedup_key(event: &StreamingEvent) -> Option<Vec<u8>> {
    if event.trace_id.is_empty() || event.span_id.is_empty() {
        return None;
    }
    let mut key = Vec::with_capacity(12 + event.tenant_id.len() + event.trace_id.len() + event.span_id.len());
    for part in [&event.tenant_id, &event.trace_id, &event.span_id] {
        key.extend_from_slice(&(part.len() as u32).to_le_bytes());
        key.extend_from_slice(part.as_bytes());
    }
    Some(key)
}

/// `(metric slot, fingerprint)` a rule compares for an event. The fingerprint covers only the
/// rule's metric value, plus the text payload when the rule scans text for PII, so a new
/// version that changes other span fields does not fire again.
fn lww_slot_fingerprint(slot: &RuleSlot, event: &StreamingEvent) -> (u64, u64) {
    let scans_pii = slot.pii_mask != 0;
    let mut slot_id: u64 = 0xcbf29ce484222325;
    fnv1a(&mut slot_id, slot.rule.metric_name.as_bytes());
    fnv1a(&mut slot_id, &[u8::from(scans_pii)]);
    let mut h: u64 = 0xcbf29ce484222325;
    fnv1a(&mut h, slot.rule.metric_name.as_bytes());
    if let Some(mv) = event.lookup_metric(&slot.rule.metric_name) {
        fnv1a(&mut h, &[1]);
        fnv1a(&mut h, &mv.to_bits().to_le_bytes());
    } else {
        fnv1a(&mut h, &[0]);
    }
    if scans_pii && let Some(ref txt) = event.text_payload {
        fnv1a(&mut h, txt.as_bytes());
    }
    (slot_id, h)
}

/// Dedup decisions of one event, one per rule in evaluation order, taken and recorded before
/// any rule is evaluated.
struct LwwDedupCtx {
    allowed: Vec<bool>,
    next: usize,
}

/// Per-span LWW dedup records, sharded by key. No record is dropped to bound memory: a
/// checkpoint moves hot records to on-disk runs, and records whose event time is before the
/// reclaim cutoff (spans past the base table's retention, or past the dedup window when
/// every rule sets one) are reclaimed during full merges.
struct LwwDedupStore {
    shards: Vec<Mutex<DedupShard>>,
    /// Runs and manifest directory, `None` for an in-memory engine.
    dir: Option<PathBuf>,
    read_only: bool,
    checkpoint_lock: Mutex<()>,
    checkpoint_running: AtomicBool,
    reclaim_before_ns: AtomicU64,
    /// Newest event time seen while every rule sets a dedup window. Kept in memory only.
    max_event_ts_ns: AtomicU64,
}

impl LwwDedupStore {
    fn empty(dir: Option<PathBuf>, read_only: bool) -> Self {
        Self {
            shards: (0..LWW_DEDUP_SHARDS)
                .map(|_| Mutex::new(DedupShard::new()))
                .collect(),
            dir,
            read_only,
            checkpoint_lock: Mutex::new(()),
            checkpoint_running: AtomicBool::new(false),
            reclaim_before_ns: AtomicU64::new(0),
            max_event_ts_ns: AtomicU64::new(0),
        }
    }

    /// Open the records listed by the manifest in `dir`. Any read failure fails open: the
    /// affected shards start empty, so at worst an unchanged update alerts again.
    fn open(dir: Option<PathBuf>, kr: Option<&KeyRing>, read_only: bool) -> Self {
        let store = Self::empty(dir, read_only);
        let Some(dir) = store.dir.clone() else {
            return store;
        };
        let manifest = dir.join(LWW_DEDUP_MANIFEST);
        if !manifest.exists() {
            return store;
        }
        let raw = match crate::streaming::load_sealed_envelope(
            &manifest,
            LWW_DEDUP_MAGIC,
            LWW_DEDUP_AAD,
            kr,
            crate::streaming::MAX_STREAMING_STATE_FILE_BYTES,
        ) {
            Ok(raw) => raw,
            Err(e) => {
                eprintln!("[trajectdb] alert LWW dedup records not loaded; dedup restarts empty: {e}");
                return store;
            }
        };
        let mut pos = 0usize;
        let mut take_u64 = |raw: &[u8]| -> Option<u64> {
            let b = raw.get(pos..pos + 8)?;
            pos += 8;
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            Some(u64::from_le_bytes(a))
        };
        let Some(shards) = take_u64(&raw) else {
            return store;
        };
        if shards != LWW_DEDUP_SHARDS as u64 {
            eprintln!("[trajectdb] alert LWW dedup manifest has {shards} shards; dedup restarts empty");
            return store;
        }
        let mut parsed = Vec::with_capacity(LWW_DEDUP_SHARDS);
        for _ in 0..LWW_DEDUP_SHARDS {
            let (Some(next_seq), Some(n)) = (take_u64(&raw), take_u64(&raw)) else {
                eprintln!("[trajectdb] alert LWW dedup manifest is truncated; dedup restarts empty");
                return store;
            };
            if n as usize > MAX_LWW_DEDUP_RUNS_PER_SHARD {
                eprintln!("[trajectdb] alert LWW dedup manifest lists too many runs; dedup restarts empty");
                return store;
            }
            let mut seqs = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let Some(seq) = take_u64(&raw) else {
                    eprintln!("[trajectdb] alert LWW dedup manifest is truncated; dedup restarts empty");
                    return store;
                };
                seqs.push(seq);
            }
            parsed.push((next_seq, seqs));
        }
        for (i, (next_seq, seqs)) in parsed.into_iter().enumerate() {
            let name = format!("s{i}");
            let mut runs = Vec::with_capacity(seqs.len());
            for seq in seqs {
                match crate::storage::seen_store::RunHandle::open(&dir, &name, seq, kr, kr.is_some()) {
                    Ok(run) => runs.push(Arc::new(run)),
                    Err(e) => {
                        eprintln!("[trajectdb] alert LWW dedup shard {i} not loaded; it restarts empty: {e}");
                        runs.clear();
                        break;
                    }
                }
            }
            if let Ok(mut shard) = store.shards[i].lock() {
                *shard = DedupShard::from_parts(HashMap::new(), runs, next_seq);
            }
        }
        store
    }

    fn shard_of(key: &[u8]) -> usize {
        let mut h: u64 = 0xcbf29ce484222325;
        fnv1a(&mut h, key);
        (h % LWW_DEDUP_SHARDS as u64) as usize
    }

    /// A run read of `key` taken without the shard lock, with the epoch it was taken at.
    /// `None` when the key is in memory or the shard has no runs.
    fn read_runs_unlocked(
        shard: &Mutex<DedupShard>,
        key: &[u8],
        kr: Option<&KeyRing>,
    ) -> Option<UnlockedRunRead> {
        let (lookup, epoch) = {
            let s = shard.lock().ok()?;
            if s.get(key).is_some() || !s.has_runs() {
                return None;
            }
            (s.lookup([key.to_vec()]), s.epoch())
        };
        Some((epoch, lookup.read::<LwwDedupRecord>(kr)))
    }

    /// The record of `key` under the shard lock: in memory, or in a run through `from_runs`
    /// when no checkpoint moved records since it was read. A read error fails open and
    /// reports no record.
    fn record_locked(
        s: &DedupShard,
        key: &[u8],
        from_runs: Option<UnlockedRunRead>,
        kr: Option<&KeyRing>,
    ) -> Option<LwwDedupRecord> {
        if let Some(rec) = s.get(key) {
            return Some(rec.clone());
        }
        if !s.has_runs() {
            return None;
        }
        let read = match from_runs {
            Some((epoch, read)) if epoch == s.epoch() => read,
            // A checkpoint moved records while the run was read; read the current runs.
            _ => s.lookup([key.to_vec()]).read::<LwwDedupRecord>(kr),
        };
        match read {
            Ok(mut found) => found.remove(key),
            Err(e) => {
                eprintln!("[trajectdb] alert LWW dedup record read failed; evaluating the event: {e}");
                None
            }
        }
    }

    /// The record of `key`, read from a run when it is not in memory. A read error fails
    /// open and reports no record.
    #[cfg(test)]
    fn get(&self, key: &[u8], kr: Option<&KeyRing>) -> Option<LwwDedupRecord> {
        let shard = &self.shards[Self::shard_of(key)];
        let from_runs = Self::read_runs_unlocked(shard, key, kr);
        let s = shard.lock().ok()?;
        Self::record_locked(&s, key, from_runs, kr)
    }

    /// Decide which rules evaluate an event of `version` for span `key`, and record that
    /// decision, in one step under the shard lock. Two concurrent copies of one event never
    /// both pass, and an older version never replaces a newer record. `slots` holds each
    /// rule's `(metric slot, fingerprint, dedup window in ns)` in evaluation order. A rule is
    /// skipped when the span already reached a newer version, or when its fingerprint is
    /// unchanged and, for a rule with a window, `ts_ns` is no more than the window past the
    /// record's event time. The record keeps the newest version and the latest event time
    /// `ts_ns`. Returns one decision per slot, and whether the shard just gained another
    /// [`LWW_DEDUP_SPILL_THRESHOLD`] in-memory records.
    fn claim(
        &self,
        key: Vec<u8>,
        version: u64,
        ts_ns: u64,
        slots: &[(u64, u64, u64)],
        kr: Option<&KeyRing>,
    ) -> (Vec<bool>, bool) {
        let shard = &self.shards[Self::shard_of(&key)];
        let from_runs = Self::read_runs_unlocked(shard, &key, kr);
        let Ok(mut s) = shard.lock() else {
            return (vec![true; slots.len()], false);
        };
        let prev = Self::record_locked(&s, &key, from_runs, kr);
        let mut next = prev.clone().unwrap_or_default();
        next.version = next.version.max(version);
        next.timestamp_ns = next.timestamp_ns.max(ts_ns);
        // A newer version is recorded even when no fingerprint changed, so a late older
        // version is still recognised as older.
        let mut changed = prev.as_ref().is_some_and(|p| version > p.version);
        let allowed: Vec<bool> = slots
            .iter()
            .map(|&(slot, fp, window_ns)| {
                if let Some(p) = &prev
                    && (version < p.version
                        || (p.fingerprint(slot) == Some(fp)
                            && (window_ns == 0
                                || ts_ns.saturating_sub(p.timestamp_ns) <= window_ns)))
                {
                    return false;
                }
                next.set_fingerprint(slot, fp);
                changed = true;
                true
            })
            .collect();
        if !changed {
            return (allowed, false);
        }
        let before = s.hot_len();
        s.insert(key, next);
        let spill = s.hot_len() / LWW_DEDUP_SPILL_THRESHOLD > before / LWW_DEDUP_SPILL_THRESHOLD;
        (allowed, spill)
    }

    /// Whether a checkpoint has work: a shard holds in-memory records, or has plaintext runs
    /// that `kr` must encrypt.
    fn needs_checkpoint(&self, kr: Option<&KeyRing>) -> bool {
        self.shards
            .iter()
            .any(|s| s.lock().is_ok_and(|s| s.hot_len() > 0 || s.needs_reencrypt(kr)))
    }

    /// Spill one shard's in-memory records to a run. A merge input run that cannot be read
    /// fails open, as [`Self::open`] does: the shard stops listing its runs, whose records
    /// are lost, and writes only its in-memory records.
    fn spill_shard(
        shard: &Mutex<DedupShard>,
        dir: &Path,
        name: &str,
        kr: Option<&KeyRing>,
        reclaim: &dyn Fn(&LwwDedupRecord) -> bool,
    ) -> Result<()> {
        for retry in [false, true] {
            let plan = shard
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .begin_spill(kr, false);
            let Some(plan) = plan else {
                return Ok(());
            };
            let written = plan.write(dir, name, kr, Some(reclaim));
            let mut s = shard
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match written {
                // Replaced runs stay until the manifest stops listing them.
                Ok(done) => {
                    let _ = s.finish_spill(done);
                    return Ok(());
                }
                Err(e @ DbError::Corruption(_)) if !retry => {
                    s.abort_spill();
                    s.discard_runs();
                    eprintln!(
                        "[trajectdb] alert LWW dedup shard {name} has a run that cannot be read; its older records are dropped: {e}"
                    );
                }
                Err(e) => {
                    s.abort_spill();
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Move every shard's in-memory records to runs, then list all runs in the manifest and
    /// remove runs it no longer lists. A shard that fails keeps its records in memory and
    /// does not stop the others. The manifest is always written, and the first failure is
    /// returned after it. `window_ns` is [`RuleRegistry::dedup_window_reclaim_ns`]: when it is
    /// set, records whose event time is more than that before the newest event time seen,
    /// capped at the wall clock so one far-future timestamp cannot reclaim every record, are
    /// reclaimed too. Checkpoints touch only node-local files and never change what a replica
    /// applies. A checkpoint taken during replicated apply gets a `window_ns` of 0, so it
    /// reads no clock.
    fn checkpoint(&self, kr: Option<&KeyRing>, window_ns: u64) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        let Some(dir) = self.dir.as_deref() else {
            return Ok(());
        };
        let _cp = self
            .checkpoint_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        fs::create_dir_all(dir)?;
        let window_cutoff = if window_ns > 0 {
            self.max_event_ts_ns
                .load(Ordering::Acquire)
                .min(now_unix_nanos())
                .saturating_sub(window_ns)
        } else {
            0
        };
        let cutoff = self
            .reclaim_before_ns
            .load(Ordering::Acquire)
            .max(window_cutoff);
        let reclaim = |r: &LwwDedupRecord| cutoff > 0 && r.timestamp_ns < cutoff;
        let reclaim: &dyn Fn(&LwwDedupRecord) -> bool = &reclaim;
        let mut manifest = Vec::with_capacity(8 + LWW_DEDUP_SHARDS * 32);
        manifest.extend_from_slice(&(LWW_DEDUP_SHARDS as u64).to_le_bytes());
        let mut listed = std::collections::HashSet::new();
        let mut first_err: Option<DbError> = None;
        for (i, shard) in self.shards.iter().enumerate() {
            let name = format!("s{i}");
            if let Err(e) = Self::spill_shard(shard, dir, &name, kr, reclaim) {
                eprintln!(
                    "[trajectdb] alert LWW dedup shard {i} checkpoint failed; its records stay in memory: {e}"
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            let s = shard
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            manifest.extend_from_slice(&s.next_seq().to_le_bytes());
            manifest.extend_from_slice(&(s.runs().len() as u64).to_le_bytes());
            for run in s.runs() {
                manifest.extend_from_slice(&run.seq().to_le_bytes());
                listed.insert(run.path().to_path_buf());
            }
        }
        crate::streaming::save_sealed_envelope(
            &dir.join(LWW_DEDUP_MANIFEST),
            LWW_DEDUP_MAGIC,
            LWW_DEDUP_AAD,
            &manifest,
            kr,
            false,
        )?;
        if let Err(e) = crate::storage::seen_store::remove_unlisted_runs(dir, &listed) {
            eprintln!("[trajectdb] alert LWW dedup run cleanup deferred: {e}");
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Sub-millisecond inline Streaming Continuous Alerts & Live Guardrail Engine.
pub struct StreamingAlertEngine {
    config: StreamingAlertEngineConfig,
    /// Dynamically updatable KMS `KeyRing` (updated via `set_key_ring` on TDE rotation/upgrade).
    key_ring: RwLock<Option<KeyRing>>,
    /// Latch enforcing fail-closed encryption once a master key or `.tae2` catalog is active (RT4-P0-5).
    require_encryption: AtomicBool,
    registry: RwLock<RuleRegistry>,
    /// Atomic count of enabled rules powering the `~0 ns` zero-rule ingest fast path.
    active_rule_count: AtomicUsize,
    /// Lock-free atomic engine counters.
    events_evaluated: AtomicU64,
    alerts_fired: AtomicU64,
    alerts_suppressed_cooldown: AtomicU64,
    alert_seq: AlertSeqAllocator,
    /// Bounded alert history ring (`<= MAX_ALERT_HISTORY`).
    history_capacity: usize,
    history: Mutex<VecDeque<AlertEvent>>,
    /// Bounded MCP notification ring.
    mcp_queue: Mutex<VecDeque<AlertEvent>>,
    /// Per-span LWW dedup records, so LWW retries, older versions and newer versions with an
    /// unchanged metric value never fire again or advance `consecutive_breaches`. Records are
    /// never cleared to bound memory; checkpoints move them to runs under
    /// `alerts/lww_dedup/`, and they survive a restart.
    lww_dedup: Arc<LwwDedupStore>,
    /// Non-blocking SSE broadcast hub.
    sse_hub: SseAlertHub,
    /// Non-blocking bounded background webhook worker.
    webhook_dispatcher: WebhookDispatcher,
    /// Pluggable custom sinks, each running on its own non-blocking bounded worker queue.
    custom_sinks: RwLock<Vec<Arc<BackgroundSinkDispatcher>>>,
    /// Serializes catalog disk persistence to keep atomic rename ordering deterministic.
    persist_lock: Mutex<()>,
}

impl StreamingAlertEngine {
    /// Create a pure in-memory [`StreamingAlertEngine`] with production defaults.
    pub fn new() -> Self {
        Self::with_config(StreamingAlertEngineConfig::default())
            .expect("default StreamingAlertEngineConfig is always valid")
    }

    /// Open a persistent [`StreamingAlertEngine`] backed by `data_dir/alerts/rules.json` or
    /// KMS-encrypted `data_dir/alerts/rules.tae2` when `key_ring` has a master key.
    pub fn open(data_dir: impl AsRef<Path>, key_ring: Option<KeyRing>) -> Result<Self> {
        Self::open_with_mode(data_dir, key_ring, false)
    }

    /// Open a persistent [`StreamingAlertEngine`] with explicit read-only mode control.
    pub fn open_with_mode(
        data_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        read_only: bool,
    ) -> Result<Self> {
        let cfg = StreamingAlertEngineConfig {
            data_dir: Some(data_dir.as_ref().to_path_buf()),
            key_ring,
            read_only,
            ..StreamingAlertEngineConfig::default()
        };
        Self::with_config(cfg)
    }

    /// Persist the exact clean-shutdown alert sequence high-water mark (`clean:<head_seq>`)
    /// so subsequent restarts continue strictly above all previously issued `seq_id` values.
    pub fn persist_clean_hwm(&self) {
        self.alert_seq.persist_clean_hwm();
    }

    /// Highest alert `seq_id` allocated so far (or restored from `alerts/.alert_seq_hwm`).
    pub fn head_seq(&self) -> u64 {
        self.alert_seq.head_seq()
    }

    /// Create or open a [`StreamingAlertEngine`] from explicit configuration.
    pub fn with_config(mut config: StreamingAlertEngineConfig) -> Result<Self> {
        config.history_capacity = config.history_capacity.clamp(1, MAX_ALERT_HISTORY);
        config.webhook_queue_capacity = config.webhook_queue_capacity.max(1);
        config.sse_subscriber_capacity = config.sse_subscriber_capacity.max(1);

        let webhook_dispatcher =
            WebhookDispatcher::spawn(config.webhook_queue_capacity, config.webhook_policy.clone());
        let sse_hub = SseAlertHub::new(config.sse_subscriber_capacity);
        let history_capacity = config.history_capacity;

        let initial_key_ring = config.key_ring.clone();
        let initial_require_enc = initial_key_ring
            .as_ref()
            .is_some_and(KeyRing::has_master_key);
        let lww_dedup = Arc::new(LwwDedupStore::open(
            config
                .data_dir
                .as_ref()
                .map(|d| d.join("alerts").join(LWW_DEDUP_DIR)),
            initial_key_ring.as_ref().filter(|kr| kr.has_master_key()),
            config.read_only,
        ));
        let alert_seq_hwm_path = config
            .data_dir
            .as_ref()
            .map(|d| d.join("alerts").join(ALERT_SEQ_HWM_FILE));
        let alert_seq = AlertSeqAllocator::open(alert_seq_hwm_path, config.read_only);
        let engine = Self {
            config,
            key_ring: RwLock::new(initial_key_ring),
            require_encryption: AtomicBool::new(initial_require_enc),
            registry: RwLock::new(RuleRegistry::new()),
            active_rule_count: AtomicUsize::new(0),
            events_evaluated: AtomicU64::new(0),
            alerts_fired: AtomicU64::new(0),
            alerts_suppressed_cooldown: AtomicU64::new(0),
            alert_seq,
            history_capacity,
            history: Mutex::new(VecDeque::with_capacity(history_capacity.min(1024))),
            mcp_queue: Mutex::new(VecDeque::with_capacity(256)),
            lww_dedup,
            sse_hub,
            webhook_dispatcher,
            custom_sinks: RwLock::new(Vec::new()),
            persist_lock: Mutex::new(()),
        };

        engine.load_catalog_from_disk()?;
        Ok(engine)
    }

    /// Lock-free `~2 ns` fast-path check returning `true` when at least one alert rule is active.
    #[inline]
    pub fn has_active_rules(&self) -> bool {
        self.active_rule_count.load(Ordering::Relaxed) > 0
    }

    /// Update or rotate the KMS `KeyRing` used to seal `alerts/rules.tae2` at rest.
    /// Re-persists the catalog atomically if disk-backed and any rules or catalog file already exist.
    pub fn set_key_ring(&self, key_ring: Option<KeyRing>) -> Result<()> {
        let _persist_guard = self
            .persist_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (prev_kr, prev_req) = {
            let mut kr_guard = self
                .key_ring
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let had_master = kr_guard.as_ref().is_some_and(KeyRing::has_master_key);
            let prev_req = self.require_encryption.load(Ordering::Acquire);
            let new_has_master = key_ring.as_ref().is_some_and(KeyRing::has_master_key);
            if (had_master || prev_req) && !new_has_master {
                return Err(DbError::PermissionDenied(
                    "refusing to strip KMS KeyRing from encrypted StreamingAlertEngine (downgrade protection)"
                        .into(),
                ));
            }
            let prev = kr_guard.clone();
            *kr_guard = key_ring;
            if new_has_master {
                self.require_encryption.store(true, Ordering::Release);
            }
            (prev, prev_req)
        };
        let snapshot_rules = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            reg.catalog.values().cloned().collect::<Vec<_>>()
        };
        let has_existing_file = self.alerts_dir().is_some_and(|d| {
            d.join("rules.json").exists() || d.join("rules.tae2").exists()
        });
        if (!snapshot_rules.is_empty() || has_existing_file)
            && let Err(e) = self.persist_catalog_locked(&snapshot_rules)
        {
            if let Ok(mut kr_guard) = self.key_ring.write() {
                *kr_guard = prev_kr;
            }
            self.require_encryption.store(prev_req, Ordering::Release);
            return Err(e);
        }
        Ok(())
    }

    /// Return `true` when encryption is required for this alert engine and no unlocked master key
    /// ring is available, or when the key ring lock cannot be read.
    pub(crate) fn is_missing_required_key_ring(&self) -> bool {
        match self.key_ring.read() {
            Ok(g) => {
                g.as_ref().is_some_and(KeyRing::is_master_locked)
                    || (self.require_encryption.load(Ordering::Acquire)
                        && !g.as_ref().is_some_and(KeyRing::has_master_key))
            }
            Err(_) => true,
        }
    }

    /// Register a new continuous alert rule (returns error if `(tenant_id, name)` already exists).
    pub fn add_rule(&self, rule: AlertRule) -> Result<()> {
        self.create_rule(rule, false)?;
        Ok(())
    }

    /// Register a continuous alert rule (`CREATE CONTINUOUS ALERT [IF NOT EXISTS]`).
    /// Returns `Ok(true)` if inserted, `Ok(false)` if skipped due to `if_not_exists`.
    pub fn create_rule(&self, rule: AlertRule, if_not_exists: bool) -> Result<bool> {
        rule.validate(&self.config.webhook_policy)?;
        let key = rule.catalog_key();
        let _persist_guard = self
            .persist_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let (snapshot_rules, prev_slots) = {
            let mut reg = self
                .registry
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if reg.catalog.contains_key(&key) {
                if if_not_exists {
                    return Ok(false);
                }
                return Err(DbError::InvalidArgument(format!(
                    "continuous alert '{}' already exists for tenant '{}'",
                    rule.name, rule.tenant_id
                )));
            }
            if reg.catalog.len() >= MAX_RULES_PER_ENGINE {
                return Err(DbError::ResourceExhausted(format!(
                    "maximum alert rule count ({MAX_RULES_PER_ENGINE}) reached"
                )));
            }
            let existing = reg.snapshot_existing_slots();
            reg.catalog.insert(key.clone(), rule);
            let active = reg.rebuild_indexes(&self.config.webhook_policy, existing.clone())?;
            self.active_rule_count.store(active, Ordering::Release);
            (reg.catalog.values().cloned().collect::<Vec<_>>(), existing)
        };

        if let Err(e) = self.persist_catalog_locked(&snapshot_rules) {
            // Roll back in-memory RuleRegistry mutation on disk/KMS persistence failure (RT4-P0-5).
            if let Ok(mut reg) = self.registry.write() {
                reg.catalog.remove(&key);
                if let Ok(active) = reg.rebuild_indexes(&self.config.webhook_policy, prev_slots) {
                    self.active_rule_count.store(active, Ordering::Release);
                }
            }
            return Err(e);
        }
        Ok(true)
    }

    /// Drop a continuous alert rule (`DROP CONTINUOUS ALERT`). Strictly tenant-scoped!
    pub fn drop_rule(&self, tenant_id: &str, name: &str) -> Result<bool> {
        let _persist_guard = self
            .persist_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let key = (tenant_id.to_string(), name.to_string());
        let (removed_rule, snapshot_rules, prev_slots) = {
            let mut reg = self
                .registry
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let Some(removed_rule) = reg.catalog.remove(&key) else {
                return Ok(false);
            };
            let existing = reg.snapshot_existing_slots();
            let active = reg.rebuild_indexes(&self.config.webhook_policy, existing.clone())?;
            self.active_rule_count.store(active, Ordering::Release);
            (
                removed_rule,
                reg.catalog.values().cloned().collect::<Vec<_>>(),
                existing,
            )
        };

        if let Err(e) = self.persist_catalog_locked(&snapshot_rules) {
            if let Ok(mut reg) = self.registry.write() {
                reg.catalog.insert(key, removed_rule);
                if let Ok(active) = reg.rebuild_indexes(&self.config.webhook_policy, prev_slots) {
                    self.active_rule_count.store(active, Ordering::Release);
                }
            }
            return Err(e);
        }
        Ok(true)
    }

    /// Enable or disable an existing tenant-scoped alert rule and persist atomically.
    pub fn set_rule_enabled(&self, tenant_id: &str, name: &str, enabled: bool) -> Result<bool> {
        let _persist_guard = self
            .persist_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let key = (tenant_id.to_string(), name.to_string());
        let (prev_enabled, snapshot_rules, prev_slots) = {
            let mut reg = self
                .registry
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let existing = reg.snapshot_existing_slots();
            let Some(rule) = reg.catalog.get_mut(&key) else {
                return Ok(false);
            };
            let prev_enabled = rule.enabled;
            rule.enabled = enabled;
            let active = reg.rebuild_indexes(&self.config.webhook_policy, existing.clone())?;
            self.active_rule_count.store(active, Ordering::Release);
            (
                prev_enabled,
                reg.catalog.values().cloned().collect::<Vec<_>>(),
                existing,
            )
        };

        if let Err(e) = self.persist_catalog_locked(&snapshot_rules) {
            if let Ok(mut reg) = self.registry.write() {
                if let Some(rule) = reg.catalog.get_mut(&key) {
                    rule.enabled = prev_enabled;
                }
                if let Ok(active) = reg.rebuild_indexes(&self.config.webhook_policy, prev_slots) {
                    self.active_rule_count.store(active, Ordering::Release);
                }
            }
            return Err(e);
        }
        Ok(true)
    }

    /// Fetch a specific rule by `(tenant_id, name)`.
    pub fn get_rule(&self, tenant_id: &str, name: &str) -> Option<AlertRule> {
        let reg = self.registry.read().ok()?;
        reg.catalog
            .get(&(tenant_id.to_string(), name.to_string()))
            .cloned()
    }

    /// List rules visible to `tenant_filter` (`Some(tid)` returns ONLY that tenant's rules;
    /// `None` returns all rules for superuser inspection).
    pub fn list_rules(&self, tenant_filter: Option<&str>) -> Vec<AlertRule> {
        let Ok(reg) = self.registry.read() else {
            return Vec::new();
        };
        reg.catalog
            .values()
            .filter(|r| tenant_filter.is_none_or(|t| r.tenant_id == t))
            .cloned()
            .collect()
    }

    /// Register a custom [`AlertSink`] backed by its own bounded non-blocking background worker.
    pub fn register_sink(&self, sink: Arc<dyn AlertSink>) -> Arc<BackgroundSinkDispatcher> {
        let dispatcher = Arc::new(BackgroundSinkDispatcher::spawn(
            sink,
            self.config.webhook_queue_capacity,
        ));
        if let Ok(mut sinks) = self.custom_sinks.write() {
            sinks.push(Arc::clone(&dispatcher));
        }
        dispatcher
    }

    /// Subscribe to live Server-Sent Events (`/api/v1/alerts/stream`).
    /// Pass `Some(tenant_id)` for strict tenant isolation or `None` for superuser.
    pub fn subscribe_sse(&self, tenant_filter: Option<String>) -> SseSubscription {
        self.sse_hub.subscribe(tenant_filter)
    }

    /// Fallibly subscribe to live SSE alerts, failing with `ResourceExhausted` when
    /// [`MAX_SSE_SUBSCRIBERS`] (`256`) concurrent subscribers are active.
    pub fn try_subscribe_sse(&self, tenant_filter: Option<String>) -> Result<SseSubscription> {
        self.sse_hub.try_subscribe(tenant_filter)
    }

    /// Unsubscribe an active SSE handle by ID.
    pub fn unsubscribe_sse(&self, id: u64) {
        self.sse_hub.unsubscribe(id);
    }

    /// Poll buffered MCP JSON-RPC 2.0 alert notifications (strictly tenant-filtered when `Some`).
    pub fn poll_mcp_notifications(
        &self,
        tenant_filter: Option<&str>,
        since_seq: u64,
        limit: usize,
    ) -> Vec<JsonValue> {
        let Ok(q) = self.mcp_queue.lock() else {
            return Vec::new();
        };
        q.iter()
            .filter(|a| a.seq_id > since_seq)
            .filter(|a| tenant_filter.is_none_or(|t| a.tenant_id == t))
            .take(limit.clamp(1, 1_000))
            .map(AlertEvent::to_mcp_notification_json)
            .collect()
    }

    /// Query bounded alert history ring (`SHOW ALERT HISTORY`), strictly filtered by `tenant_filter`.
    pub fn alert_history(
        &self,
        tenant_filter: Option<&str>,
        since_seq: u64,
        limit: usize,
    ) -> Vec<AlertEvent> {
        let Ok(hist) = self.history.lock() else {
            return Vec::new();
        };
        hist.iter()
            .filter(|a| a.seq_id > since_seq)
            .filter(|a| tenant_filter.is_none_or(|t| a.tenant_id == t))
            .take(limit.clamp(1, MAX_ALERT_HISTORY))
            .cloned()
            .collect()
    }

    /// Serialize `SHOW CONTINUOUS ALERTS` result as canonical JSON for SQL/HTTP/MCP routes.
    pub fn show_continuous_alerts_json(&self, tenant_filter: Option<&str>) -> JsonValue {
        self.show_continuous_alerts_json_redacted(tenant_filter, false)
    }

    /// Serialize `SHOW CONTINUOUS ALERTS` result, redacting webhook URL paths/queries when
    /// `redact_webhooks` is `true` (non-admin callers, RT4-P1-3).
    pub fn show_continuous_alerts_json_redacted(
        &self,
        tenant_filter: Option<&str>,
        redact_webhooks: bool,
    ) -> JsonValue {
        let rules = self.list_rules(tenant_filter);
        let mut root = BTreeMap::new();
        root.insert("count".into(), JsonValue::Int(rules.len() as i64));
        root.insert(
            "alerts".into(),
            JsonValue::Array(
                rules
                    .iter()
                    .map(|r| {
                        if redact_webhooks {
                            r.to_json_redacted()
                        } else {
                            r.to_json()
                        }
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }

    /// Serialize `SHOW ALERT HISTORY` result as canonical JSON for SQL/HTTP/MCP routes.
    pub fn show_alert_history_json(
        &self,
        tenant_filter: Option<&str>,
        since_seq: u64,
        limit: usize,
    ) -> JsonValue {
        let events = self.alert_history(tenant_filter, since_seq, limit);
        let mut root = BTreeMap::new();
        root.insert("count".into(), JsonValue::Int(events.len() as i64));
        root.insert(
            "history".into(),
            JsonValue::Array(events.iter().map(AlertEvent::to_json).collect()),
        );
        JsonValue::Object(root)
    }

    /// Wait until all background webhook & custom sink queues finish draining (or timeout expires).
    pub fn flush_sinks(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        if !self.webhook_dispatcher.wait_idle(timeout) {
            return false;
        }
        let sinks: Vec<Arc<BackgroundSinkDispatcher>> = self
            .custom_sinks
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        for s in sinks {
            let rem = timeout.saturating_sub(start.elapsed());
            if !s.wait_idle(rem) {
                return false;
            }
        }
        true
    }

    /// Snapshot lock-free counters and queue stats.
    pub fn stats(&self) -> AlertEngineStats {
        let wh = self.webhook_dispatcher.stats();
        let total_rules = self.registry.read().map(|r| r.catalog.len()).unwrap_or(0);
        let history_len = self.history.lock().map(|h| h.len()).unwrap_or(0);
        let mcp_queued = self.mcp_queue.lock().map(|q| q.len()).unwrap_or(0);
        AlertEngineStats {
            events_evaluated: self.events_evaluated.load(Ordering::Relaxed),
            alerts_fired: self.alerts_fired.load(Ordering::Relaxed),
            alerts_suppressed_cooldown: self.alerts_suppressed_cooldown.load(Ordering::Relaxed),
            active_rules: self.active_rule_count.load(Ordering::Relaxed),
            total_rules,
            history_len,
            history_capacity: self.history_capacity,
            webhook_enqueued: wh.enqueued,
            webhook_delivered: wh.delivered,
            webhook_failed: wh.failed,
            webhook_dropped_full: wh.dropped_full,
            webhook_ssrf_blocked: wh.ssrf_blocked_at_connect,
            sse_subscribers: self.sse_hub.subscriber_count(),
            sse_delivered: self.sse_hub.delivered_count(),
            sse_dropped: self.sse_hub.dropped_count(),
            mcp_queued,
        }
    }

    /// Evaluate a TrajectDB [`Span`] inline on the ingest hot path.
    /// Zero-rule fast path avoids even constructing a [`StreamingEvent`]!
    #[inline]
    pub fn evaluate_span(&self, tenant_id: &str, span: &Span) -> Vec<AlertEvent> {
        if self.active_rule_count.load(Ordering::Relaxed) == 0 {
            self.events_evaluated.fetch_add(1, Ordering::Relaxed);
            return Vec::new();
        }
        let has_matching_rules = self
            .registry
            .read()
            .map(|reg| !reg.global_rules.is_empty() || reg.by_tenant.contains_key(tenant_id))
            .unwrap_or(false);
        if !has_matching_rules {
            self.events_evaluated.fetch_add(1, Ordering::Relaxed);
            return Vec::new();
        }
        let event = StreamingEvent::from_span(tenant_id, span);
        self.evaluate_event(&event)
    }

    /// Evaluate a single [`StreamingEvent`] inline on the ingest hot path (`< 50 µs` budget).
    ///
    /// - Zero active rules globally: ~2 ns (two relaxed atomics, zero locks, zero allocations).
    /// - Tenant with zero rules (and no global rules): ~20 ns (single shared RwLock read + HashMap lookup).
    /// - Non-firing evaluations allocate ZERO bytes on the heap.
    #[inline]
    fn is_deleted_lww_event(event: &StreamingEvent) -> bool {
        event
            .extra_metrics
            .iter()
            .any(|(k, v)| k == "is_deleted" && *v != 0.0)
    }

    fn lww_dedup_key_ring(&self) -> Option<KeyRing> {
        self.key_ring
            .read()
            .ok()
            .and_then(|kr| kr.clone())
            .filter(KeyRing::has_master_key)
    }

    /// Decide, and record before any rule is evaluated, which of the event's rules (`slots`,
    /// in evaluation order) evaluate it. See [`LwwDedupStore::claim`]. `None` when the event
    /// names no span. When a shard gains another [`LWW_DEDUP_SPILL_THRESHOLD`] records, a
    /// background checkpoint moves them to disk. That spawn is skipped during replicated
    /// apply; there every flush still checkpoints before it prunes the WAL, through
    /// [`Self::checkpoint_lww_dedup`]. `window_reclaim_ns` is the registry's
    /// [`RuleRegistry::dedup_window_reclaim_ns`].
    fn claim_lww_dedup<'a>(
        &self,
        event: &StreamingEvent,
        event_ts_ns: u64,
        slots: impl Iterator<Item = &'a RuleSlot>,
        window_reclaim_ns: u64,
        kr: Option<&KeyRing>,
    ) -> Option<LwwDedupCtx> {
        let key = lww_dedup_key(event)?;
        let version = event
            .extra_metrics
            .iter()
            .find(|(k, _)| k == "_version")
            .map(|(_, v)| *v as u64)
            .unwrap_or(0);
        let fingerprints: Vec<(u64, u64, u64)> = slots
            .map(|slot| {
                let (slot_id, fp) = lww_slot_fingerprint(slot, event);
                let window_ns = slot.rule.dedup_window_secs.saturating_mul(1_000_000_000);
                (slot_id, fp, window_ns)
            })
            .collect();
        if window_reclaim_ns > 0 {
            self.lww_dedup
                .max_event_ts_ns
                .fetch_max(event_ts_ns, Ordering::Relaxed);
        }
        let (allowed, spill) = self
            .lww_dedup
            .claim(key, version, event_ts_ns, &fingerprints, kr);
        if spill
            && !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none()
        {
            self.spawn_lww_dedup_checkpoint(window_reclaim_ns);
        }
        Some(LwwDedupCtx { allowed, next: 0 })
    }

    /// Whether the next rule, in the order given to [`Self::claim_lww_dedup`], evaluates the
    /// event.
    #[inline]
    fn lww_dedup_allows(ctx: &mut Option<LwwDedupCtx>) -> bool {
        let Some(ctx) = ctx.as_mut() else {
            return true;
        };
        let allowed = ctx.allowed.get(ctx.next).copied().unwrap_or(true);
        ctx.next += 1;
        allowed
    }

    /// Record the dedup state of a replayed span without evaluating any rule, so open-time
    /// replay of the retained WAL restores records that a crash lost since the last
    /// checkpoint. Rules that scan text for PII are left out, because a replayed span may no
    /// longer carry its text payload. A no-op without active rules.
    pub fn record_lww_dedup_replay(&self, event: &StreamingEvent) {
        if self.active_rule_count.load(Ordering::Relaxed) == 0 || Self::is_deleted_lww_event(event)
        {
            return;
        }
        let Ok(reg) = self.registry.read() else {
            return;
        };
        let tenant_slots = reg.by_tenant.get(event.tenant_id.as_str());
        if tenant_slots.is_none() && reg.global_rules.is_empty() {
            return;
        }
        let event_ts_ns = if event.timestamp_ns > 0 {
            event.timestamp_ns
        } else {
            now_unix_nanos()
        };
        let slots = tenant_slots
            .into_iter()
            .flatten()
            .chain(reg.global_rules.iter())
            .filter(|slot| slot.pii_mask == 0)
            .map(|slot| &**slot);
        let kr = self.lww_dedup_key_ring();
        let _ = self.claim_lww_dedup(
            event,
            event_ts_ns,
            slots,
            reg.dedup_window_reclaim_ns,
            kr.as_ref(),
        );
    }

    /// Start a background dedup checkpoint unless one is running. The caller may hold the
    /// rule registry lock, so `window_ns` comes from the caller.
    fn spawn_lww_dedup_checkpoint(&self, window_ns: u64) {
        let kr = self.lww_dedup_key_ring();
        // Never write plaintext records while encryption is required and the key ring is
        // locked; `checkpoint_lww_dedup` reports that case.
        if self.lww_dedup.dir.is_none()
            || (kr.is_none() && self.require_encryption.load(Ordering::Acquire))
            || self
                .lww_dedup
                .checkpoint_running
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return;
        }
        let store = Arc::clone(&self.lww_dedup);
        let spawned = thread::Builder::new()
            .name("tdb-alert-dedup-ckpt".into())
            .spawn(move || {
                if let Err(e) = store.checkpoint(kr.as_ref(), window_ns) {
                    eprintln!("[trajectdb] alert LWW dedup checkpoint failed: {e}");
                }
                store.checkpoint_running.store(false, Ordering::Release);
            });
        if spawned.is_err() {
            self.lww_dedup
                .checkpoint_running
                .store(false, Ordering::Release);
        }
    }

    /// Move the in-memory LWW dedup records to on-disk runs and list them in
    /// `alerts/lww_dedup/manifest.tald`, so dedup survives a restart. `FLUSH`, every flush
    /// that prunes the WAL (also during replicated apply) and enabling TDE call this.
    /// Records whose event time is before the reclaim cutoff are dropped when runs are
    /// fully merged. During replicated apply only the retention cutoff applies, so the
    /// checkpoint reads no clock; a later checkpoint outside apply applies the window cutoff.
    /// A no-op for an in-memory engine, or when no record is in memory and no run needs
    /// encrypting. While encryption is required and the key ring is locked, it refuses to
    /// write plaintext records and the records stay in memory.
    pub fn checkpoint_lww_dedup(&self) -> Result<()> {
        if self.config.read_only {
            return Ok(());
        }
        let kr = self.lww_dedup_key_ring();
        if self.lww_dedup.dir.is_none() || !self.lww_dedup.needs_checkpoint(kr.as_ref()) {
            return Ok(());
        }
        if kr.is_none() && self.require_encryption.load(Ordering::Acquire) {
            return Err(DbError::PermissionDenied(
                "refusing to write plaintext alert LWW dedup records while KMS encryption is required and KeyRing is locked"
                    .into(),
            ));
        }
        let in_apply = crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some();
        let window_ns = if in_apply {
            0
        } else {
            self.registry
                .read()
                .map(|reg| reg.dedup_window_reclaim_ns)
                .unwrap_or(0)
        };
        self.lww_dedup.checkpoint(kr.as_ref(), window_ns)
    }

    /// Set the event time before which LWW dedup records may be reclaimed: spans older than
    /// the base table's retention. `0` keeps every record.
    pub fn set_lww_dedup_reclaim_before_ns(&self, cutoff_ns: u64) {
        self.lww_dedup
            .reclaim_before_ns
            .store(cutoff_ns, Ordering::Release);
    }

    pub fn evaluate_event(&self, event: &StreamingEvent) -> Vec<AlertEvent> {
        self.events_evaluated.fetch_add(1, Ordering::Relaxed);
        if self.active_rule_count.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }
        if Self::is_deleted_lww_event(event) {
            return Vec::new();
        }

        let mut fired_with_routes: Vec<(AlertEvent, AlertSinkRoute)> = Vec::new();
        {
            let Ok(reg) = self.registry.read() else {
                return Vec::new();
            };
            let tenant_slots = reg.by_tenant.get(event.tenant_id.as_str());
            if tenant_slots.is_none() && reg.global_rules.is_empty() {
                return Vec::new();
            }
            let event_ts_ns = if event.timestamp_ns > 0 {
                event.timestamp_ns
            } else {
                now_unix_nanos()
            };
            let kr = self.lww_dedup_key_ring();
            let mut dedup = self.claim_lww_dedup(
                event,
                event_ts_ns,
                tenant_slots
                    .into_iter()
                    .flatten()
                    .chain(reg.global_rules.iter())
                    .map(|slot| &**slot),
                reg.dedup_window_reclaim_ns,
                kr.as_ref(),
            );

            if let Some(slots) = tenant_slots {
                for slot in slots {
                    if !Self::lww_dedup_allows(&mut dedup) {
                        continue;
                    }
                    if let Some(alert) = slot.evaluate(
                        event,
                        event_ts_ns,
                        &self.alert_seq,
                        &self.alerts_suppressed_cooldown,
                    ) {
                        fired_with_routes.push((alert, AlertSinkRoute::from_slot(slot)));
                    }
                }
            }
            for slot in &reg.global_rules {
                if !Self::lww_dedup_allows(&mut dedup) {
                    continue;
                }
                if let Some(alert) = slot.evaluate(
                    event,
                    event_ts_ns,
                    &self.alert_seq,
                    &self.alerts_suppressed_cooldown,
                ) {
                    fired_with_routes.push((alert, AlertSinkRoute::from_slot(slot)));
                }
            }
        }

        if fired_with_routes.is_empty() {
            return Vec::new();
        }
        self.record_and_dispatch(fired_with_routes)
    }

    /// Evaluate a batch of [`StreamingEvent`]s amortizing the shared registry `RwLock::read()`.
    pub fn evaluate_batch(&self, events: &[StreamingEvent]) -> Vec<AlertEvent> {
        if events.is_empty() {
            return Vec::new();
        }
        self.events_evaluated
            .fetch_add(events.len() as u64, Ordering::Relaxed);
        if self.active_rule_count.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }

        let mut fired_with_routes: Vec<(AlertEvent, AlertSinkRoute)> = Vec::new();
        {
            let Ok(reg) = self.registry.read() else {
                return Vec::new();
            };
            let has_global = !reg.global_rules.is_empty();
            let mut cached_wall_ns: Option<u64> = None;
            let kr = self.lww_dedup_key_ring();

            for event in events {
                if Self::is_deleted_lww_event(event) {
                    continue;
                }
                let tenant_slots = reg.by_tenant.get(event.tenant_id.as_str());
                if tenant_slots.is_none() && !has_global {
                    continue;
                }
                let event_ts_ns = if event.timestamp_ns > 0 {
                    event.timestamp_ns
                } else {
                    *cached_wall_ns.get_or_insert_with(now_unix_nanos)
                };
                let mut dedup = self.claim_lww_dedup(
                    event,
                    event_ts_ns,
                    tenant_slots
                        .into_iter()
                        .flatten()
                        .chain(reg.global_rules.iter())
                        .map(|slot| &**slot),
                    reg.dedup_window_reclaim_ns,
                    kr.as_ref(),
                );
                if let Some(slots) = tenant_slots {
                    for slot in slots {
                        if !Self::lww_dedup_allows(&mut dedup) {
                            continue;
                        }
                        if let Some(alert) = slot.evaluate(
                            event,
                            event_ts_ns,
                            &self.alert_seq,
                            &self.alerts_suppressed_cooldown,
                        ) {
                            fired_with_routes.push((alert, AlertSinkRoute::from_slot(slot)));
                        }
                    }
                }
                if has_global {
                    for slot in &reg.global_rules {
                        if !Self::lww_dedup_allows(&mut dedup) {
                            continue;
                        }
                        if let Some(alert) = slot.evaluate(
                            event,
                            event_ts_ns,
                            &self.alert_seq,
                            &self.alerts_suppressed_cooldown,
                        ) {
                            fired_with_routes.push((alert, AlertSinkRoute::from_slot(slot)));
                        }
                    }
                }
            }
        }

        if fired_with_routes.is_empty() {
            return Vec::new();
        }
        self.record_and_dispatch(fired_with_routes)
    }

    fn record_and_dispatch(
        &self,
        fired_with_routes: Vec<(AlertEvent, AlertSinkRoute)>,
    ) -> Vec<AlertEvent> {
        self.alerts_fired
            .fetch_add(fired_with_routes.len() as u64, Ordering::Relaxed);

        // 1. Append to bounded alert history ring (strictly <= history_capacity).
        if let Ok(mut hist) = self.history.lock() {
            for (alert, _) in &fired_with_routes {
                if hist.len() >= self.history_capacity {
                    hist.pop_front();
                }
                hist.push_back(alert.clone());
            }
        }

        // 2. Non-blocking dispatch to per-rule sink + custom background sinks.
        let custom_sinks = self
            .custom_sinks
            .read()
            .ok()
            .filter(|v| !v.is_empty())
            .map(|v| v.clone());

        let mut out = Vec::with_capacity(fired_with_routes.len());
        for (alert, route) in fired_with_routes {
            match route {
                AlertSinkRoute::InMemoryRing => {}
                AlertSinkRoute::SseBroadcast => {
                    self.sse_hub.broadcast(&alert);
                }
                AlertSinkRoute::Webhook(parsed_url) => {
                    let _ = self
                        .webhook_dispatcher
                        .try_enqueue(parsed_url, alert.clone());
                }
                AlertSinkRoute::McpNotification => {
                    if let Ok(mut q) = self.mcp_queue.lock() {
                        if q.len() >= DEFAULT_MCP_QUEUE_CAPACITY {
                            q.pop_front();
                        }
                        q.push_back(alert.clone());
                    }
                }
            }
            if let Some(ref sinks) = custom_sinks {
                for s in sinks {
                    let _ = s.try_enqueue(alert.clone());
                }
            }
            out.push(alert);
        }
        out
    }

    // ========================================================================
    // Persistent Atomic Catalog (`alerts/rules.json` or KMS `alerts/rules.tae2`)
    // ========================================================================

    fn alerts_dir(&self) -> Option<PathBuf> {
        self.config.data_dir.as_ref().map(|d| d.join("alerts"))
    }

    fn persist_catalog_locked(&self, rules: &[AlertRule]) -> Result<()> {
        static CATALOG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        if self.config.read_only {
            return Err(DbError::PermissionDenied(
                "cannot persist alert catalog on a read-only alert engine".into(),
            ));
        }
        let Some(alerts_dir) = self.alerts_dir() else {
            return Ok(());
        };
        fs::create_dir_all(&alerts_dir)?;

        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert(
            "rules".into(),
            JsonValue::Array(rules.iter().map(AlertRule::to_json).collect()),
        );
        let mut plaintext = JsonValue::Object(root).to_canonical_string().into_bytes();

        let seq = CATALOG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        let encrypt_kr = self
            .key_ring
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone()
            .filter(|kr| kr.has_master_key());

        if encrypt_kr.is_none() && self.require_encryption.load(Ordering::Acquire) {
            zeroize_bytes(&mut plaintext);
            return Err(DbError::PermissionDenied(
                "refusing to write plaintext alerts/rules.json while KMS encryption is required and KeyRing is locked"
                    .into(),
            ));
        }

        if let Some(kr) = encrypt_kr {
            let sealed = kr.encrypt(ALERTS_CATALOG_AAD, &plaintext);
            zeroize_bytes(&mut plaintext);
            let sealed = sealed?;
            let dst = alerts_dir.join("rules.tae2");
            let tmp = alerts_dir.join(format!(".tmp.rules.{pid}.{seq}.tae2"));
            atomic_write_and_sync(&tmp, &dst, &alerts_dir, &sealed)?;
            // Ensure no stale plaintext rule catalog lingers after upgrading to KMS encryption.
            let plain_path = alerts_dir.join("rules.json");
            if plain_path.exists() {
                let _ = fs::remove_file(plain_path);
            }
        } else {
            let dst = alerts_dir.join("rules.json");
            let tmp = alerts_dir.join(format!(".tmp.rules.{pid}.{seq}.json"));
            let res = atomic_write_and_sync(&tmp, &dst, &alerts_dir, &plaintext);
            zeroize_bytes(&mut plaintext);
            res?;
        }
        Ok(())
    }

    fn load_catalog_from_disk(&self) -> Result<()> {
        let Some(alerts_dir) = self.alerts_dir() else {
            return Ok(());
        };
        let enc_path = alerts_dir.join("rules.tae2");
        let plain_path = alerts_dir.join("rules.json");

        let active_kr = self
            .key_ring
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .clone()
            .filter(|k| k.has_master_key());

        let raw_json_bytes: Vec<u8> = if enc_path.exists() {
            let sealed = fs::read(&enc_path)?;
            let kr = active_kr.as_ref().ok_or_else(|| {
                DbError::PermissionDenied(
                    "encrypted alerts/rules.tae2 catalog present but KeyRing has no master key"
                        .into(),
                )
            })?;
            self.require_encryption.store(true, Ordering::Release);
            kr.decrypt(ALERTS_CATALOG_AAD, &sealed)?
        } else if plain_path.exists() {
            if active_kr.is_some() || self.require_encryption.load(Ordering::Acquire) {
                return Err(DbError::Corruption(
                    "plaintext downgrade rejected: unencrypted alerts/rules.json under active KMS KeyRing"
                        .into(),
                ));
            }
            fs::read(&plain_path)?
        } else {
            return Ok(());
        };

        let mut buf = raw_json_bytes;
        let parsed = std::str::from_utf8(&buf)
            .map_err(|_| DbError::Corruption("alert rules catalog is not valid UTF-8".into()))
            .and_then(json::parse);
        zeroize_bytes(&mut buf);
        let root = parsed?;

        let rules_arr = root
            .get("rules")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DbError::Corruption("alert rules catalog missing 'rules' array".into()))?;

        let mut loaded = BTreeMap::new();
        for item in rules_arr {
            let rule = AlertRule::from_json(item)?;
            rule.validate(&self.config.webhook_policy)?;
            loaded.insert(rule.catalog_key(), rule);
        }

        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        reg.catalog = loaded;
        let active = reg.rebuild_indexes(&self.config.webhook_policy, HashMap::new())?;
        self.active_rule_count.store(active, Ordering::Release);
        Ok(())
    }
}

impl Default for StreamingAlertEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StreamingAlertEngine {
    fn drop(&mut self) {
        self.persist_clean_hwm();
    }
}

enum AlertSinkRoute {
    InMemoryRing,
    SseBroadcast,
    Webhook(ParsedWebhookUrl),
    McpNotification,
}

impl AlertSinkRoute {
    #[inline]
    fn from_slot(slot: &RuleSlot) -> Self {
        match &slot.rule.sink {
            AlertSinkConfig::InMemoryRing => AlertSinkRoute::InMemoryRing,
            AlertSinkConfig::SseBroadcast => AlertSinkRoute::SseBroadcast,
            AlertSinkConfig::Webhook { .. } => match &slot.parsed_webhook {
                Some(u) => AlertSinkRoute::Webhook(u.clone()),
                None => AlertSinkRoute::InMemoryRing,
            },
            AlertSinkConfig::McpNotification => AlertSinkRoute::McpNotification,
        }
    }
}

fn atomic_write_and_sync(tmp: &Path, dst: &Path, dir: &Path, bytes: &[u8]) -> Result<()> {
    let res: Result<()> = (|| {
        {
            let mut f = fs::File::create(tmp)?;
            f.write_all(bytes)?;
            f.sync_data()?;
        }
        fs::rename(tmp, dst)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    let _ = crate::storage::kernel_io::sync_dir(dir);
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod lww_dedup_tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "tdb_alert_dedup_{label}_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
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

    fn cost_rule(name: &str) -> AlertRule {
        AlertRule {
            name: name.into(),
            tenant_id: "default".into(),
            is_global_superuser: false,
            metric_name: "cost_usd".into(),
            enabled: true,
            severity: AlertSeverity::Warning,
            condition: AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 0.5,
                consecutive_breaches: 1,
            },
            cooldown_ms: 0,
            dedup_window_secs: 0,
            sink: AlertSinkConfig::InMemoryRing,
            created_ns: 1,
        }
    }

    fn ev(span_id: &str, version: u64, cost: f64, ts: u64) -> StreamingEvent {
        let mut e = StreamingEvent::metric("default", "cost_usd", cost);
        e.trace_id = "0af7651916cd43dd8448eb211c80319c".into();
        e.span_id = span_id.into();
        e.timestamp_ns = ts;
        e.extra_metrics.push(("_version".into(), version as f64));
        e
    }

    fn fired(eng: &StreamingAlertEngine) -> u64 {
        eng.stats().alerts_fired
    }

    #[test]
    fn unchanged_update_does_not_fire_after_more_than_100k_other_spans() {
        let eng = StreamingAlertEngine::new();
        eng.add_rule(cost_rule("r")).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 1));
        assert_eq!(fired(&eng), 1);
        for i in 0..120_000u64 {
            eng.evaluate_event(&ev(&format!("{i:016x}"), 1, 0.1, 2));
        }
        assert_eq!(fired(&eng), 1);
        // The span's record was not cleared, so an unchanged update stays silent.
        eng.evaluate_event(&ev("d", 2, 1.0, 3));
        assert_eq!(fired(&eng), 1);
        // Control: a changed metric fires exactly once.
        eng.evaluate_event(&ev("d", 3, 2.0, 4));
        eng.evaluate_event(&ev("d", 3, 2.0, 4));
        assert_eq!(fired(&eng), 2);
    }

    /// Ten rules on two metrics and 200,000 other spans: an unchanged update of an early span
    /// fires no rule, and a change to one metric fires only the rules on that metric.
    #[test]
    fn ten_rules_skip_an_unchanged_update_after_200k_other_spans() {
        let eng = StreamingAlertEngine::new();
        for i in 0..5u32 {
            let mut cost = cost_rule(&format!("cost{i}"));
            cost.condition = AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 0.5 + f64::from(i) * 0.1,
                consecutive_breaches: 1,
            };
            eng.add_rule(cost).unwrap();
            let mut latency = cost_rule(&format!("latency{i}"));
            latency.metric_name = "latency_ms".into();
            latency.condition = AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 100.0 * f64::from(i + 1),
                consecutive_breaches: 1,
            };
            eng.add_rule(latency).unwrap();
        }
        let with_latency = |span: &str, version: u64, cost: f64, latency: f64, ts: u64| {
            let mut e = ev(span, version, cost, ts);
            e.extra_metrics.push(("latency_ms".into(), latency));
            e
        };
        eng.evaluate_event(&with_latency("d", 1, 1.0, 1_000.0, 1));
        assert_eq!(fired(&eng), 10, "every rule fires for the first version");
        for i in 0..200_000u64 {
            eng.evaluate_event(&with_latency(format!("{i:016x}").as_str(), 1, 0.1, 1.0, 2));
        }
        assert_eq!(fired(&eng), 10);
        eng.evaluate_event(&with_latency("d", 2, 1.0, 1_000.0, 3));
        assert_eq!(fired(&eng), 10, "no rule fires for an unchanged update");
        // Control: a changed cost fires the five cost rules once each, and the latency rules,
        // whose metric did not change, stay silent.
        eng.evaluate_event(&with_latency("d", 3, 2.0, 1_000.0, 4));
        eng.evaluate_event(&with_latency("d", 3, 2.0, 1_000.0, 4));
        assert_eq!(fired(&eng), 15);
    }

    #[test]
    fn rules_on_the_same_metric_share_a_record_and_still_decide_independently() {
        let eng = StreamingAlertEngine::new();
        eng.add_rule(cost_rule("r1")).unwrap();
        eng.add_rule(cost_rule("r2")).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 1));
        assert_eq!(fired(&eng), 2, "both rules fire for the first version");
        eng.evaluate_event(&ev("d", 2, 1.0, 2));
        assert_eq!(fired(&eng), 2);
        eng.evaluate_event(&ev("d", 3, 2.0, 3));
        assert_eq!(fired(&eng), 4, "both rules fire for a changed metric");
        // An older version never fires, even with a different metric value.
        eng.evaluate_event(&ev("d", 2, 5.0, 4));
        assert_eq!(fired(&eng), 4);
        let key = lww_dedup_key(&ev("d", 0, 0.0, 0)).unwrap();
        let rec = eng.lww_dedup.get(&key, None).unwrap();
        assert_eq!(rec.version, 3);
        assert_eq!(rec.fingerprints.len(), 1, "one fingerprint per metric");
    }

    #[test]
    fn dedup_records_survive_a_checkpoint_and_reopen() {
        let dir = TempDir::new("reopen");
        {
            let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
            eng.add_rule(cost_rule("r")).unwrap();
            eng.evaluate_event(&ev("d", 1, 1.0, 1));
            for i in 0..1_000u64 {
                eng.evaluate_event(&ev(&format!("{i:016x}"), 1, 0.1, 2));
            }
            assert_eq!(fired(&eng), 1);
            eng.checkpoint_lww_dedup().unwrap();
        }
        let dedup_dir = dir.0.join("alerts").join(LWW_DEDUP_DIR);
        assert!(dedup_dir.join(LWW_DEDUP_MANIFEST).exists());
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.evaluate_event(&ev("d", 2, 1.0, 3));
        assert_eq!(fired(&eng), 0, "the unchanged update stays silent after reopen");
        eng.evaluate_event(&ev("d", 3, 2.0, 4));
        assert_eq!(fired(&eng), 1);

        // A second checkpoint merges runs and keeps the newest record.
        eng.checkpoint_lww_dedup().unwrap();
        drop(eng);
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.evaluate_event(&ev("d", 3, 2.0, 5));
        eng.evaluate_event(&ev("d", 2, 9.0, 5));
        assert_eq!(fired(&eng), 0);
    }

    #[test]
    fn a_damaged_manifest_fails_open() {
        let dir = TempDir::new("damaged");
        {
            let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
            eng.add_rule(cost_rule("r")).unwrap();
            eng.evaluate_event(&ev("d", 1, 1.0, 1));
            eng.checkpoint_lww_dedup().unwrap();
        }
        let manifest = dir.0.join("alerts").join(LWW_DEDUP_DIR).join(LWW_DEDUP_MANIFEST);
        fs::write(&manifest, b"not a manifest").unwrap();
        let eng = StreamingAlertEngine::open(&dir.0, None).expect("open never fails on dedup state");
        eng.evaluate_event(&ev("d", 2, 1.0, 2));
        assert_eq!(fired(&eng), 1, "without records the update is evaluated");
    }

    #[test]
    fn records_before_the_reclaim_cutoff_are_dropped_at_a_full_merge() {
        let dir = TempDir::new("reclaim");
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.add_rule(cost_rule("r")).unwrap();
        eng.evaluate_event(&ev("old", 1, 1.0, 100));
        eng.evaluate_event(&ev("new", 1, 1.0, 1_000));
        assert_eq!(fired(&eng), 2);
        eng.set_lww_dedup_reclaim_before_ns(500);
        // Each shard's first spill merges everything, so the cutoff applies.
        eng.checkpoint_lww_dedup().unwrap();
        eng.evaluate_event(&ev("new", 2, 1.0, 1_001));
        assert_eq!(fired(&eng), 2, "a record after the cutoff is kept");
        eng.evaluate_event(&ev("old", 2, 1.0, 101));
        assert_eq!(fired(&eng), 3, "a reclaimed span is evaluated again");
    }

    #[test]
    fn dedup_record_round_trips() {
        use crate::storage::seen_store::StoreRecord;
        let mut rec = LwwDedupRecord {
            version: 7,
            timestamp_ns: 9,
            fingerprints: Vec::new(),
        };
        rec.set_fingerprint(5, 50);
        rec.set_fingerprint(2, 20);
        rec.set_fingerprint(5, 51);
        assert_eq!(rec.fingerprints, vec![(2, 20), (5, 51)]);
        let mut bytes = Vec::new();
        rec.encode(&mut bytes);
        assert_eq!(LwwDedupRecord::decode(&bytes).unwrap(), rec);
        assert!(LwwDedupRecord::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn concurrent_copies_of_one_event_fire_exactly_once() {
        let eng = Arc::new(StreamingAlertEngine::new());
        eng.add_rule(cost_rule("r")).unwrap();
        for round in 0..50u64 {
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let eng = Arc::clone(&eng);
                    let barrier = Arc::clone(&barrier);
                    thread::spawn(move || {
                        barrier.wait();
                        eng.evaluate_event(&ev(&format!("c{round}"), 1, 1.0, 1));
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            assert_eq!(fired(&eng), round + 1, "round {round}");
        }
    }

    #[test]
    fn a_newer_version_with_an_unchanged_metric_silences_a_late_older_version() {
        let eng = StreamingAlertEngine::new();
        eng.add_rule(cost_rule("r")).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 1));
        eng.evaluate_event(&ev("d", 3, 1.0, 3));
        eng.evaluate_event(&ev("d", 2, 2.0, 2));
        assert_eq!(fired(&eng), 1);
        let key = lww_dedup_key(&ev("d", 0, 0.0, 0)).unwrap();
        assert_eq!(eng.lww_dedup.get(&key, None).unwrap().version, 3);
    }

    #[test]
    fn a_record_of_an_event_without_a_timestamp_keeps_the_evaluation_time() {
        let dir = TempDir::new("no_ts");
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.add_rule(cost_rule("r")).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 0));
        assert_eq!(fired(&eng), 1);
        let key = lww_dedup_key(&ev("d", 0, 0.0, 0)).unwrap();
        assert!(eng.lww_dedup.get(&key, None).unwrap().timestamp_ns > 1_000);
        eng.set_lww_dedup_reclaim_before_ns(1_000);
        eng.checkpoint_lww_dedup().unwrap();
        eng.evaluate_event(&ev("d", 2, 1.0, 0));
        assert_eq!(fired(&eng), 1, "the record was not reclaimed as if its time were 0");
    }

    #[test]
    fn a_shard_with_an_unreadable_run_drops_it_and_the_checkpoint_still_succeeds() {
        use crate::storage::seen_store::{list_run_seqs, run_file_name};
        let dir = TempDir::new("bad_shard");
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.add_rule(cost_rule("r")).unwrap();
        let shard = |span: &str| LwwDedupStore::shard_of(&lww_dedup_key(&ev(span, 0, 0.0, 0)).unwrap());
        let other = (0..1_000u64)
            .map(|i| format!("{i:016x}"))
            .find(|s| shard(s) != shard("d"))
            .unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 1));
        eng.evaluate_event(&ev(&other, 1, 1.0, 1));
        assert_eq!(fired(&eng), 2);
        eng.checkpoint_lww_dedup().unwrap();
        let dedup_dir = dir.0.join("alerts").join(LWW_DEDUP_DIR);
        let name = format!("s{}", shard("d"));
        let seqs = list_run_seqs(&dedup_dir, &name).unwrap();
        assert_eq!(seqs.len(), 1);
        fs::remove_file(dedup_dir.join(run_file_name(&name, seqs[0]))).unwrap();
        // A new record in that shard makes the next checkpoint merge the missing run.
        eng.evaluate_event(&ev("d", 2, 2.0, 2));
        assert_eq!(fired(&eng), 3, "without its record the update is evaluated");
        eng.checkpoint_lww_dedup()
            .expect("one shard with a bad run does not fail the checkpoint");
        drop(eng);
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.evaluate_event(&ev(&other, 2, 1.0, 3));
        eng.evaluate_event(&ev("d", 3, 2.0, 3));
        assert_eq!(fired(&eng), 0, "both shards kept their newest records");
    }

    #[test]
    fn checkpoint_refuses_plaintext_records_while_encryption_is_required() {
        let dir = TempDir::new("latch");
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        eng.add_rule(cost_rule("r")).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 1));
        eng.require_encryption.store(true, Ordering::Release);
        let err = eng.checkpoint_lww_dedup().unwrap_err();
        assert!(matches!(err, DbError::PermissionDenied(_)), "got: {err}");
        let manifest = dir.0.join("alerts").join(LWW_DEDUP_DIR).join(LWW_DEDUP_MANIFEST);
        assert!(!manifest.exists());
        // The record stays in memory.
        eng.evaluate_event(&ev("d", 2, 1.0, 2));
        assert_eq!(fired(&eng), 1);
    }

    #[test]
    fn a_replayed_span_is_recorded_without_firing() {
        let eng = StreamingAlertEngine::new();
        eng.add_rule(cost_rule("r")).unwrap();
        eng.record_lww_dedup_replay(&ev("d", 1, 1.0, 1));
        assert_eq!(fired(&eng), 0);
        eng.evaluate_event(&ev("d", 2, 1.0, 2));
        assert_eq!(fired(&eng), 0, "an unchanged update after the replay stays silent");
        eng.evaluate_event(&ev("d", 3, 2.0, 3));
        assert_eq!(fired(&eng), 1);
    }

    #[test]
    fn an_unchanged_update_after_more_than_100k_other_spans_does_not_count_as_a_breach() {
        let eng = StreamingAlertEngine::new();
        let mut rule = cost_rule("r");
        rule.condition = AlertCondition::MetricThreshold {
            op: ComparisonOp::Gt,
            threshold: 0.5,
            consecutive_breaches: 2,
        };
        eng.add_rule(rule).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, 1));
        // Spans without the rule's metric add dedup records and leave its breach count alone.
        for i in 0..120_000u64 {
            let mut other = ev(&format!("{i:016x}"), 1, 0.0, 2);
            other.metric_name = "latency_ms".into();
            eng.evaluate_event(&other);
        }
        // Evaluated again, version 2 would be the second consecutive breach and fire.
        eng.evaluate_event(&ev("d", 2, 1.0, 3));
        assert_eq!(fired(&eng), 0);
        // Control: a breach by another span is the second consecutive one.
        eng.evaluate_event(&ev("e", 1, 1.0, 4));
        assert_eq!(fired(&eng), 1);
    }

    #[test]
    fn a_dedup_window_evaluates_a_repeat_again_once_it_has_passed() {
        const SEC: u64 = 1_000_000_000;
        let eng = StreamingAlertEngine::new();
        let mut windowed = cost_rule("windowed");
        windowed.dedup_window_secs = 60;
        eng.add_rule(windowed).unwrap();
        eng.add_rule(cost_rule("unlimited")).unwrap();
        eng.evaluate_event(&ev("d", 1, 1.0, SEC));
        assert_eq!(fired(&eng), 2);
        // Within the window both rules skip an unchanged update.
        eng.evaluate_event(&ev("d", 2, 1.0, 30 * SEC));
        assert_eq!(fired(&eng), 2);
        // More than 60 s after the record's newest event time, the windowed rule evaluates
        // the repeat again; the rule without a window still skips it.
        eng.evaluate_event(&ev("d", 3, 1.0, 100 * SEC));
        assert_eq!(fired(&eng), 3);
        // An older version is skipped by every rule, however late it arrives.
        eng.evaluate_event(&ev("d", 1, 1.0, 1_000 * SEC));
        assert_eq!(fired(&eng), 3);
    }

    #[test]
    fn checkpoints_reclaim_records_past_the_longest_window_only_when_every_rule_sets_one() {
        const SEC: u64 = 1_000_000_000;
        for every_rule_windowed in [true, false] {
            let dir = TempDir::new("window_reclaim");
            let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
            let mut short = cost_rule("short");
            short.dedup_window_secs = 60;
            eng.add_rule(short).unwrap();
            let mut long = cost_rule("long");
            long.dedup_window_secs = if every_rule_windowed { 120 } else { 0 };
            eng.add_rule(long).unwrap();
            eng.evaluate_event(&ev("old", 1, 1.0, SEC));
            eng.evaluate_event(&ev("new", 1, 1.0, 1_000 * SEC));
            assert_eq!(fired(&eng), 4);
            // Each shard's first checkpoint merges everything, so the cutoff applies.
            eng.checkpoint_lww_dedup().unwrap();
            // A retry inside both windows is skipped only while its record is kept.
            eng.evaluate_event(&ev("old", 1, 1.0, 2 * SEC));
            let expected = if every_rule_windowed { 6 } else { 4 };
            assert_eq!(fired(&eng), expected, "every_rule_windowed = {every_rule_windowed}");
            // The record within the longest window is kept either way.
            eng.evaluate_event(&ev("new", 1, 1.0, 1_001 * SEC));
            assert_eq!(fired(&eng), expected);
        }
    }

    /// A checkpoint taken during replicated apply moves records to runs but applies no
    /// window cutoff, because that cutoff reads the wall clock.
    #[test]
    fn a_checkpoint_during_replicated_apply_applies_no_window_cutoff() {
        const SEC: u64 = 1_000_000_000;
        let dir = TempDir::new("apply_window");
        let eng = StreamingAlertEngine::open(&dir.0, None).unwrap();
        let mut windowed = cost_rule("windowed");
        windowed.dedup_window_secs = 60;
        eng.add_rule(windowed).unwrap();
        eng.evaluate_event(&ev("old", 1, 1.0, SEC));
        eng.evaluate_event(&ev("new", 1, 1.0, 1_000 * SEC));
        assert_eq!(fired(&eng), 2);
        // Each shard's first checkpoint merges everything; outside apply the window cutoff
        // would reclaim the record of "old" here.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 1, || {
            eng.checkpoint_lww_dedup().unwrap();
        });
        let dedup_dir = dir.0.join("alerts").join(LWW_DEDUP_DIR);
        assert!(dedup_dir.join(LWW_DEDUP_MANIFEST).exists(), "the records moved to runs");
        let key = lww_dedup_key(&ev("old", 0, 0.0, 0)).unwrap();
        assert!(eng.lww_dedup.get(&key, None).is_some(), "no window cutoff during apply");
        eng.evaluate_event(&ev("old", 1, 1.0, 2 * SEC));
        assert_eq!(fired(&eng), 2, "a retry inside the window is still skipped");
    }

    #[test]
    fn the_dedup_window_is_serialized_only_when_set_and_bounded() {
        let plain = cost_rule("r");
        assert!(plain.to_json().get("dedup_window_secs").is_none());
        assert_eq!(AlertRule::from_json(&plain.to_json()).unwrap().dedup_window_secs, 0);
        let mut windowed = cost_rule("w");
        windowed.dedup_window_secs = 90;
        assert_eq!(AlertRule::from_json(&windowed.to_json()).unwrap().dedup_window_secs, 90);
        assert!(windowed.validate(&WebhookSecurityPolicy::default()).is_ok());
        windowed.dedup_window_secs = MAX_ALERT_DEDUP_WINDOW_SECS + 1;
        assert!(windowed.validate(&WebhookSecurityPolicy::default()).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::Rng64;

    fn naive_median_and_mad(vals: &[f64]) -> (f64, f64) {
        let mut s = vals.to_vec();
        s.sort_by(f64::total_cmp);
        let n = s.len();
        let med = if n % 2 == 1 {
            s[n / 2]
        } else {
            0.5 * (s[n / 2 - 1] + s[n / 2])
        };
        let mut devs: Vec<f64> = s.iter().map(|&v| (v - med).abs()).collect();
        devs.sort_by(f64::total_cmp);
        let mad = if n % 2 == 1 {
            devs[n / 2]
        } else {
            0.5 * (devs[n / 2 - 1] + devs[n / 2])
        };
        (med, mad)
    }

    #[test]
    fn test_exact_two_pointer_mad_matches_naive_across_random_sizes() {
        let mut rng = Rng64::from_seed(0x00C0_FFEE_1907);
        for n in [1usize, 2, 3, 4, 5, 6, 7, 16, 17, 63, 64, 128, 129] {
            for trial in 0..25 {
                let mut vals: Vec<f64> = if trial == 0 {
                    vec![42.0; n]
                } else {
                    (0..n)
                        .map(|_| ((rng.next_u64() % 200) as f64) - 100.0 + (rng.next_f64() * 0.5))
                        .collect()
                };
                let (exp_med, exp_mad) = naive_median_and_mad(&vals);
                vals.sort_by(f64::total_cmp);
                let (got_med, got_mad) = exact_median_and_mad_sorted(&vals);
                assert!(
                    (got_med - exp_med).abs() < 1e-12,
                    "median mismatch for n={n}: got={got_med} exp={exp_med}"
                );
                assert!(
                    (got_mad - exp_mad).abs() < 1e-12,
                    "MAD mismatch for n={n}: got={got_mad} exp={exp_mad}"
                );
            }
        }
    }

    #[test]
    fn test_luhn_and_obfuscated_ssrf_validators() {
        // Valid Visa & Amex Luhn
        assert!(is_valid_luhn(&[
            4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
        ]));
        assert!(is_valid_luhn(&[
            3, 7, 8, 2, 8, 2, 2, 4, 6, 3, 1, 0, 0, 0, 5
        ]));
        // Invalid check digit & all zeros
        assert!(!is_valid_luhn(&[
            4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2
        ]));
        assert!(!is_valid_luhn(&[0; 16]));

        let strict = WebhookSecurityPolicy::default();
        assert!(validate_webhook_url("https://hooks.example.com/alerts", &strict).is_ok());
        assert!(validate_webhook_url("http://2130706433/hook", &strict).is_err()); // decimal 127.0.0.1
        assert!(validate_webhook_url("http://0x7f000001/hook", &strict).is_err()); // hex 127.0.0.1
        assert!(validate_webhook_url("http://0177.0.0.1/hook", &strict).is_err()); // octal 127.0.0.1
        assert!(validate_webhook_url("http://[::ffff:169.254.169.254]/latest", &strict).is_err());
        assert!(validate_webhook_url("http://[fc00::1]/hook", &strict).is_err());
        assert!(validate_webhook_url("http://[fe80::1]/hook", &strict).is_err());
        assert!(validate_webhook_url("https://public.com@169.254.169.254/hook", &strict).is_err());
        assert!(validate_webhook_url("gopher://127.0.0.1:6379/_INFO", &strict).is_err());
    }

    #[test]
    fn test_rule_json_roundtrip_all_conditions() {
        let rules = vec![
            AlertRule::new(
                "r_cusum",
                "t1",
                "latency_ms",
                AlertCondition::CusumDrift {
                    target_mean: 50.0,
                    slack_k: 5.0,
                    threshold_h: 25.0,
                    reset_on_fire: true,
                },
                AlertSeverity::Warning,
                5000,
                AlertSinkConfig::InMemoryRing,
            ),
            AlertRule::new(
                "r_psi",
                "t1",
                "score",
                AlertCondition::StreamingPsi {
                    bin_edges: vec![0.25, 0.5, 0.75],
                    baseline_probs: vec![0.25, 0.25, 0.25, 0.25],
                    window_size: 100,
                    min_samples: 50,
                    psi_threshold: 0.20,
                },
                AlertSeverity::Critical,
                1000,
                AlertSinkConfig::SseBroadcast,
            ),
            AlertRule::new(
                "r_mad",
                "t1",
                "latency_ms",
                AlertCondition::RollingMadOutlier {
                    window_size: 64,
                    z_sigma: 5.0,
                    min_samples: 16,
                    min_mad: 1e-6,
                },
                AlertSeverity::Warning,
                100,
                AlertSinkConfig::McpNotification,
            ),
            AlertRule::new(
                "r_pii",
                "t1",
                "output_text",
                AlertCondition::PiiSecretLeak {
                    classes: vec![PiiClass::ApiKey, PiiClass::CreditCard],
                },
                AlertSeverity::Critical,
                0,
                AlertSinkConfig::Webhook {
                    url: "https://alerts.example.com/pii".into(),
                },
            ),
            AlertRule::new(
                "r_kv",
                "t1",
                "kv_cache_hit_ratio",
                AlertCondition::KvCacheCliff {
                    min_hit_ratio: 0.5,
                    min_consecutive: 3,
                    min_prompt_tokens: 128,
                },
                AlertSeverity::Warning,
                0,
                AlertSinkConfig::InMemoryRing,
            ),
            AlertRule::new(
                "r_safety",
                "t1",
                "ttc_s",
                AlertCondition::SafetyTrigger(SafetyTriggerKind::TimeToCollision { min_ttc_s: 1.5 }),
                AlertSeverity::Critical,
                0,
                AlertSinkConfig::SseBroadcast,
            ),
            AlertRule::new(
                "r_thr",
                "t1",
                "cost_usd",
                AlertCondition::MetricThreshold {
                    op: ComparisonOp::Ge,
                    threshold: 10.0,
                    consecutive_breaches: 2,
                },
                AlertSeverity::Info,
                1000,
                AlertSinkConfig::InMemoryRing,
            ),
        ];

        for rule in rules {
            let j = rule.to_json();
            let decoded = AlertRule::from_json(&j).unwrap();
            assert_eq!(decoded, rule);
        }
    }

    #[test]
    fn test_metric_threshold_with_consecutive_hysteresis() {
        let engine = StreamingAlertEngine::new();
        engine
            .add_rule(AlertRule::new(
                "cost_hysteresis",
                "tenant_a",
                "cost_usd",
                AlertCondition::MetricThreshold {
                    op: ComparisonOp::Gt,
                    threshold: 5.0,
                    consecutive_breaches: 3,
                },
                AlertSeverity::Warning,
                0,
                AlertSinkConfig::InMemoryRing,
            ))
            .unwrap();

        // 2 breaches followed by recovery -> 0 alerts
        assert!(engine.evaluate_event(&StreamingEvent::metric("tenant_a", "cost_usd", 6.0)).is_empty());
        assert!(engine.evaluate_event(&StreamingEvent::metric("tenant_a", "cost_usd", 7.0)).is_empty());
        assert!(engine.evaluate_event(&StreamingEvent::metric("tenant_a", "cost_usd", 2.0)).is_empty());
        // 3 consecutive breaches -> fires on 3rd
        assert!(engine.evaluate_event(&StreamingEvent::metric("tenant_a", "cost_usd", 6.0)).is_empty());
        assert!(engine.evaluate_event(&StreamingEvent::metric("tenant_a", "cost_usd", 7.0)).is_empty());
        let fired = engine.evaluate_event(&StreamingEvent::metric("tenant_a", "cost_usd", 8.0));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_name, "cost_hysteresis");
    }
}
