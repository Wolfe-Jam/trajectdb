#!/usr/bin/env python3
"""TrajectDB v1.12.0 — Production Resumable Checkpointed ClickHouse -> TrajectDB Migration & Shadow-Diff Engine.

Zero external dependencies (Python 3 stdlib only). Replaces external Postgres/TaskDB
orchestration with a durable local SQLite WAL checkpoint journal, read-only bounded
ClickHouse `FINAL` + keyset pagination extraction (`(start_time, id) > (last_ts, last_id)`),
exact integer nanosecond timestamp conversion, FutureAGI table & LWW (`_version`/`is_deleted`/
`_peerdb_version`/`_peerdb_is_deleted`) preservation, generic companion custom table migration
via ClickHouse `INSERT INTO <table> FORMAT JSONEachRow`, `--cutoff-ts` + `--overlap-secs`
cutover overlap watermarks, deterministic Idempotency-Key + span-ID deduplicated TrajectDB
ingestion, and paired SQL shadow-diff parity verification.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
from decimal import Decimal, InvalidOperation
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

LOG = logging.getLogger("clickhouse_to_trajectdb")

SPAN_TABLES = (
    "spans",
    "observations",
    "tracer_observation_span",
    "tracer_observation_span_v2",
)
SCORE_TABLES = (
    "scores",
    "eval_results",
    "tracer_eval_logger",
    "tracer_eval_logger_v2",
    "model_hub_score",
)
ANNOTATION_TABLES = ("annotations",)
COMPANION_CUSTOM_TABLES = (
    "traces",
    "trace_sessions",
    "end_users",
    "end_user_id_remap",
    "trace_session_id_remap",
    "model_hub_cell",
    "usage_apicalllog",
    "trajectory_items",
    "derived_metric_spans",
    "derived_metric_traces",
    "derived_metric_sessions",
    "property_catalog",
    "property_values",
    "list_current_spans",
    "list_current_traces",
)
ALLOWED_TABLES = SPAN_TABLES + SCORE_TABLES + ANNOTATION_TABLES + COMPANION_CUSTOM_TABLES

TABLE_TS_COLUMNS: Dict[str, str] = {
    "spans": "start_time",
    "observations": "start_time",
    "tracer_observation_span": "start_time",
    "tracer_observation_span_v2": "start_time",
    "scores": "created_at",
    "eval_results": "created_at",
    "tracer_eval_logger": "created_at",
    "tracer_eval_logger_v2": "created_at",
    "model_hub_score": "created_at",
    "annotations": "created_at",
    "traces": "start_time",
    "trace_sessions": "first_seen",
    "end_users": "first_seen",
    "end_user_id_remap": "updated_at",
    "trace_session_id_remap": "updated_at",
    "model_hub_cell": "created_at",
    "usage_apicalllog": "created_at",
    "trajectory_items": "created_at",
    "derived_metric_spans": "updated_at",
    "derived_metric_traces": "updated_at",
    "derived_metric_sessions": "updated_at",
    "property_catalog": "updated_at",
    "property_values": "updated_at",
    "list_current_spans": "updated_at",
    "list_current_traces": "updated_at",
}

DEFAULT_MAX_BYTES_PER_QUERY = 500_000_000
DEFAULT_MAX_EXECUTION_TIME = 60

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
INT_STR_RE = re.compile(r"^[0-9]+$")
DEC_STR_RE = re.compile(r"^[0-9]+\.[0-9]+$")
EPOCH_UTC = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
_CH_DATETIME64_NS_MIN = -(1 << 63)
_CH_DATETIME64_NS_MAX = (1 << 63) - 1


def table_kind(table_name: str) -> str:
    low = table_name.strip().lower()
    validate_sql_ident(low, "table")
    if low in SPAN_TABLES:
        return "spans"
    if low in SCORE_TABLES:
        return "scores"
    if low in ANNOTATION_TABLES:
        return "annotations"
    return "custom"


def _has_explicit_tz_offset(raw: str) -> bool:
    """Return True when a datetime string carries an explicit timezone offset (`Z` or `±HH[:MM]`)."""
    s = raw.strip()
    if len(s) <= 10 or s[10] not in ("T", "t", " "):
        return False
    time_part = s[11:]
    if time_part.endswith(("Z", "z")):
        return True
    return bool(re.search(r"[+-]\d{2}(?::?\d{2})?$", time_part))


def _normalize_iso_datetime_str(s: str) -> Tuple[str, str, int]:
    """Split an ISO-8601 / ClickHouse datetime string into `(base_part, tz_suffix, frac_ns)`.

    Accepts `Z`/`z`, `±HH:MM`, `±HHMM`, and `±HH` offsets, space or `T`/`t` separators, and
    fractional seconds up to nanosecond precision with pure integer arithmetic.
    """
    iso = s
    if len(iso) > 10 and iso[10] in (" ", "t"):
        iso = iso[:10] + "T" + iso[11:]
    if iso.endswith("Z") or iso.endswith("z"):
        iso = iso[:-1]
        tz_suffix = "+00:00"
    elif "T" in iso:
        m_tz = re.search(r"([+-]\d{2}(?::?\d{2})?)$", iso)
        if m_tz:
            raw_tz = m_tz.group(1)
            iso = iso[: m_tz.start()]
            if len(raw_tz) == 3:
                tz_suffix = f"{raw_tz}:00"
            elif len(raw_tz) == 5:
                tz_suffix = f"{raw_tz[:3]}:{raw_tz[3:]}"
            else:
                tz_suffix = raw_tz
        else:
            tz_suffix = "+00:00"
    else:
        tz_suffix = "+00:00"

    frac_ns = 0
    if "." in iso:
        base_part, frac_part = iso.split(".", 1)
        if not frac_part or not re.fullmatch(r"[0-9]+", frac_part):
            raise ValueError(f"invalid fractional seconds in timestamp: {s!r}")
        frac_ns = int((frac_part + "000000000")[:9])
    else:
        base_part = iso
    return base_part, tz_suffix, frac_ns


def format_ns_to_utc_ch_timestamp(ns: int, scale: int = 9) -> str:
    """Format signed Unix nanoseconds as ClickHouse UTC `DateTime64(scale)` text.

    Preserves negative (pre-1970) timestamps via floor division so fractional digits stay in
    `[0, 10^scale - 1]` without clamping to 1970-01-01.
    """
    if scale < 0 or scale > 9:
        raise ValueError(f"unsupported ClickHouse DateTime64 scale: {scale}")
    whole_secs, sub_ns = divmod(int(ns), 1_000_000_000)
    dt_utc = EPOCH_UTC + dt.timedelta(seconds=whole_secs)
    base = (
        f"{dt_utc.year:04d}-{dt_utc.month:02d}-{dt_utc.day:02d} "
        f"{dt_utc.hour:02d}:{dt_utc.minute:02d}:{dt_utc.second:02d}"
    )
    if scale == 0:
        return base
    frac = f"{sub_ns:09d}"[:scale]
    return f"{base}.{frac}"


def _format_ch_utc_datetime64_expr(raw: str) -> Optional[str]:
    """Render a timestamp string as an explicit ClickHouse UTC `toDateTime64(..., scale, 'UTC')`.

    Uses signed nanosecond offsets so pre-1970 `DateTime64` values (e.g. `1900-01-01` through
    `1969-12-31`) are preserved accurately instead of clamping to the Unix epoch. Uses scale 9
    across the full ClickHouse `DateTime64(9)` Int64 range (`1900-01-01`..`2262-04-11`), falling
    back to scale 8 for post-2262 `DateTime64(0..8)` values (through `2299-12-31`).
    """
    signed_ns = parse_timestamp_to_signed_ns(raw)
    if signed_ns is None:
        return None
    scale = 9 if (_CH_DATETIME64_NS_MIN <= signed_ns <= _CH_DATETIME64_NS_MAX) else 8
    try:
        utc_ts_lit = escape_sql_literal(format_ns_to_utc_ch_timestamp(signed_ns, scale=scale))
    except OverflowError:
        return None
    return f"toDateTime64('{utc_ts_lit}', {scale}, 'UTC')"


def parse_iso_utc(raw: str) -> dt.datetime:
    """Parse an ISO-8601 / ClickHouse UTC timestamp into an aware UTC datetime."""
    s = raw.strip()
    if not s:
        raise ValueError("empty timestamp")
    base_part, tz_suffix, frac_ns = _normalize_iso_datetime_str(s)
    if "T" in base_part:
        parsed = dt.datetime.fromisoformat(base_part + tz_suffix)
    else:
        parsed = dt.datetime.fromisoformat(base_part).replace(tzinfo=dt.timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).replace(microsecond=frac_ns // 1_000)


def compute_effective_cutoff_ts(cutoff_ts: str, overlap_secs: int = 0) -> str:
    """Return effective upper watermark `cutoff_ts + overlap_secs` as ClickHouse UTC DateTime64 text."""
    if not cutoff_ts or not cutoff_ts.strip():
        return ""
    s = cutoff_ts.strip()
    base_part, tz_suffix, frac_ns = _normalize_iso_datetime_str(s)
    if "T" in base_part:
        parsed = dt.datetime.fromisoformat(base_part + tz_suffix)
    else:
        parsed = dt.datetime.fromisoformat(base_part).replace(tzinfo=dt.timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    eff = parsed.astimezone(dt.timezone.utc) + dt.timedelta(seconds=max(0, int(overlap_secs)))
    if frac_ns % 1_000:
        return f"{eff.strftime('%Y-%m-%d %H:%M:%S')}.{frac_ns:09d}"
    eff = eff.replace(microsecond=frac_ns // 1_000)
    return eff.strftime("%Y-%m-%d %H:%M:%S.%f")


def cutoff_predicate_for_table(
    table: str,
    effective_cutoff_ts: str,
    ts_col_override: str = "",
) -> str:
    """Build a ClickHouse upper-watermark predicate for `--cutoff-ts` + `--overlap-secs`."""
    if not effective_cutoff_ts:
        return ""
    ts_col = (ts_col_override or TABLE_TS_COLUMNS.get(table.strip().lower(), "")).strip()
    if not ts_col:
        return ""
    validate_sql_ident(ts_col, "cutoff timestamp column")
    ts_lit = escape_sql_literal(effective_cutoff_ts)
    prec = (
        9
        if ("." in effective_cutoff_ts and len(effective_cutoff_ts.split(".", 1)[1]) > 6)
        else 6
    )
    return f"`{ts_col}` <= toDateTime64('{ts_lit}', {prec}, 'UTC')"


def tdb_cutoff_predicate_for_table(
    table: str,
    effective_cutoff_ts: str,
    ts_col_override: str = "",
) -> str:
    """Build a TrajectDB SQL upper-watermark predicate for `--cutoff-ts` + `--overlap-secs`."""
    if not effective_cutoff_ts:
        return ""
    ts_col = (ts_col_override or TABLE_TS_COLUMNS.get(table.strip().lower(), "")).strip()
    if not ts_col:
        return ""
    validate_sql_ident(ts_col, "cutoff timestamp column")
    ts_lit = escape_tdb_sql_literal(effective_cutoff_ts)
    return f"{ts_col} <= '{ts_lit}'"


def format_jsoneachrow_insert(table: str, rows: Sequence[Dict[str, Any]]) -> str:
    """Format a ClickHouse `INSERT INTO <table> FORMAT JSONEachRow` payload for custom tables."""
    validate_sql_ident(table, "table")
    lines = [f"INSERT INTO {table} FORMAT JSONEachRow"]
    for row in rows:
        lines.append(json.dumps(row, separators=(",", ":"), sort_keys=True))
    return "\n".join(lines) + "\n"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def escape_sql_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def escape_tdb_sql_literal(value: str) -> str:
    return value.replace("'", "''")


def validate_sql_ident(name: str, label: str) -> str:
    if not SQL_IDENT_RE.match(name):
        raise ValueError(f"invalid {label} identifier: {name!r}")
    return name


_SENSITIVE_QUERY_KEYS = frozenset(
    {"password", "pass", "pwd", "api_key", "apikey", "token", "access_token", "key", "secret"}
)
_SECRET_BODY_RE = re.compile(
    r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+\S+|"
    r"(?:x-api-key|x-clickhouse-key)\s*:\s*\S+|"
    r"(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"(?:password|api_key|token|secret)\s*=\s*[^\s&;\"']+)"
)


def redact_url(raw_url: str) -> str:
    """Strip embedded userinfo credentials and sensitive query params from a URL for safe logging/JSON."""
    if not raw_url:
        return raw_url
    try:
        parts = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return "<invalid-url>"
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    if parts.username is not None or parts.password is not None:
        netloc = f"***@{netloc}"
    query = parts.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, "REDACTED" if k.strip().lower() in _SENSITIVE_QUERY_KEYS else v)
            for k, v in pairs
        ]
        query = urllib.parse.urlencode(redacted_pairs)
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def sanitize_error_body(raw: str, max_len: int = 256) -> str:
    """Redact credentials/tokens from HTTP error bodies and truncate safely."""
    cleaned = _SECRET_BODY_RE.sub("[REDACTED]", raw)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def load_secret_from_file(path: str, label: str) -> str:
    """Load a secret from a file (preferring mode 0600) stripping trailing newlines."""
    st = os.stat(path)
    if stat.S_IMODE(st.st_mode) & 0o077:
        LOG.warning(
            "Security warning: %s file %s has permissive mode %o (expected 0600)",
            label,
            path,
            stat.S_IMODE(st.st_mode),
        )
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().rstrip("\r\n")


def normalize_status(raw: Any) -> str:
    if raw is None:
        return "UNSET"
    s = str(raw).strip().upper()
    if s in ("OK", "STATUS_CODE_OK", "1", "SUCCESS"):
        return "OK"
    if s in ("ERROR", "ERR", "STATUS_CODE_ERROR", "FAILED", "FAIL", "2"):
        return "ERROR"
    return "UNSET"


def parse_flexible_bool(val: Any) -> Optional[bool]:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, float):
        return math.isfinite(val) and val != 0.0
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "t", "y"):
        return True
    if s in ("0", "false", "no", "f", "n"):
        return False
    return None


def parse_optional_u64(val: Any) -> Optional[int]:
    if val is None or val == "" or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    s = str(val).strip()
    if INT_STR_RE.match(s):
        return int(s)
    try:
        d = Decimal(s)
        if d.is_finite() and d >= 0 and d == int(d):
            return int(d)
    except (InvalidOperation, ValueError):
        pass
    return None


def canonical_hex_id(raw: Any, expected_hex_len: int) -> str:
    if raw is None:
        return ""
    s = str(raw).strip()
    if not s:
        return ""
    cleaned = s.replace("-", "").lower()
    if len(cleaned) == expected_hex_len and HEX_RE.match(cleaned):
        return cleaned
    return s


def _scale_epoch_int_to_ns(num: int) -> Optional[int]:
    if num <= 0:
        return None
    if num >= 10**17:
        return num
    if num >= 10**14:
        return num * 1_000
    if num >= 10**11:
        return num * 1_000_000
    return num * 1_000_000_000


def _scale_decimal_epoch_to_ns(int_part: str, frac_part: str) -> Optional[int]:
    whole = int(int_part)
    if whole <= 0:
        return None
    frac_digits = re.sub(r"[^0-9]", "", frac_part)
    if whole >= 10**17:
        return whole
    if whole >= 10**14:
        sub = int((frac_digits + "000")[:3]) if frac_digits else 0
        return whole * 1_000 + sub
    if whole >= 10**11:
        sub = int((frac_digits + "000000")[:6]) if frac_digits else 0
        return whole * 1_000_000 + sub
    sub = int((frac_digits + "000000000")[:9]) if frac_digits else 0
    return whole * 1_000_000_000 + sub


def parse_timestamp_to_signed_ns(val: Any) -> Optional[int]:
    """Parse ClickHouse DateTime/DateTime64 string or integer/decimal epoch into EXACT signed Unix ns.

    Uses pure arbitrary-precision integer arithmetic (ZERO IEEE-754 float precision loss!) and
    preserves negative offsets for pre-1970 `DateTime64` timestamps (`1900-01-01`..`1969-12-31`).
    """
    if val is None or val == "" or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return _scale_epoch_int_to_ns(val)
    if isinstance(val, float):
        if not math.isfinite(val) or val <= 0:
            return None
        s_dec = format(Decimal(str(val)), "f")
        if "." in s_dec:
            ip, fp = s_dec.split(".", 1)
            return _scale_decimal_epoch_to_ns(ip, fp)
        return _scale_epoch_int_to_ns(int(s_dec))

    s = str(val).strip()
    if not s:
        return None
    if INT_STR_RE.match(s):
        return _scale_epoch_int_to_ns(int(s))
    if DEC_STR_RE.match(s):
        ip, fp = s.split(".", 1)
        return _scale_decimal_epoch_to_ns(ip, fp)

    # ISO-8601 / ClickHouse DateTime64: "YYYY-MM-DD[ T]HH:MM:SS[.fffffffff][Z|+05:30|+0530|+05]"
    try:
        base_part, tz_suffix, frac_ns = _normalize_iso_datetime_str(s)
        if "T" in base_part:
            parsed = dt.datetime.fromisoformat(base_part + tz_suffix)
        else:
            parsed = dt.datetime.fromisoformat(base_part).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    delta = parsed.astimezone(dt.timezone.utc) - EPOCH_UTC
    whole_secs = delta.days * 86_400 + delta.seconds
    return whole_secs * 1_000_000_000 + frac_ns


def parse_timestamp_to_ns(val: Any) -> Optional[int]:
    """Parse ClickHouse DateTime/DateTime64(9) string or integer/decimal epoch into EXACT Unix ns.

    Uses pure arbitrary-precision integer arithmetic (ZERO IEEE-754 float precision loss!).
    Pre-1970 values clamp to 0 for unsigned TrajectDB span/score timestamp fields.
    """
    signed_ns = parse_timestamp_to_signed_ns(val)
    if signed_ns is None:
        return None
    return 0 if signed_ns < 0 else signed_ns


def latency_ms_to_ns(val: Any) -> int:
    if val is None or val == "" or isinstance(val, bool):
        return 0
    try:
        d = Decimal(str(val))
        if not d.is_finite() or d <= 0:
            return 0
        return int(d * Decimal(1_000_000))
    except (InvalidOperation, ValueError):
        return 0


def parse_json_if_str(val: Any) -> Any:
    if not isinstance(val, str):
        return val
    stripped = val.strip()
    if not stripped or stripped[0] not in ("{", "["):
        return val
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        return val


def to_number(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    try:
        f = float(val)
        return f if math.isfinite(f) else default
    except (ValueError, TypeError):
        return default


def to_int(val: Any, default: int = 0) -> int:
    if val is None or val == "" or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if INT_STR_RE.match(s) or (s.startswith("-") and INT_STR_RE.match(s[1:])):
        return int(s)
    try:
        return int(Decimal(s))
    except (InvalidOperation, ValueError):
        return default


def _extract_lww_fields(row: Dict[str, Any]) -> Tuple[Optional[int], Optional[int], Optional[bool], Optional[bool]]:
    ver = parse_optional_u64(row.get("_version"))
    peerdb_ver = parse_optional_u64(row.get("_peerdb_version"))
    is_del = parse_flexible_bool(row.get("is_deleted"))
    peerdb_del = parse_flexible_bool(row.get("_peerdb_is_deleted"))
    return ver, peerdb_ver, is_del, peerdb_del


def map_clickhouse_span(row: Dict[str, Any]) -> Dict[str, Any]:
    """Map a FutureAGI ClickHouse `spans`/`tracer_observation_span` row into TrajectDB JSON."""
    span_id = canonical_hex_id(row.get("span_id") or row.get("id"), 16)
    trace_id = canonical_hex_id(row.get("trace_id"), 32)
    parent_span_id = canonical_hex_id(row.get("parent_span_id"), 16)

    user_id = str(row.get("user_id") or row.get("end_user_id") or "")
    session_id = str(row.get("session_id") or row.get("trace_session_id") or "")
    conversation_id = str(row.get("conversation_id") or session_id)

    start_ns = parse_timestamp_to_ns(row.get("start_ns"))
    if start_ns is None:
        start_ns = parse_timestamp_to_ns(row.get("start_time"))
    if start_ns is None:
        start_ns = parse_timestamp_to_ns(row.get("start_time_unix_nano") or row.get("timestamp"))
    if start_ns is None:
        raw_val = (
            row.get("start_ns")
            if row.get("start_ns") is not None
            else row.get("start_time")
            if row.get("start_time") is not None
            else row.get("start_time_unix_nano") or row.get("timestamp")
        )
        raise ValueError(
            f"Span {span_id!r} has missing or unparseable start_time: {raw_val!r}"
        )

    end_ns = parse_timestamp_to_ns(row.get("end_ns"))
    if end_ns is None:
        end_ns = parse_timestamp_to_ns(row.get("end_time"))
    if end_ns is None:
        end_ns = parse_timestamp_to_ns(row.get("end_time_unix_nano"))
    latency_ms = row.get("latency_ms") if row.get("latency_ms") is not None else row.get("duration_ms")
    if end_ns is None:
        if latency_ms is not None and latency_ms != "":
            end_ns = start_ns + latency_ms_to_ns(latency_ms)
        else:
            end_ns = start_ns
    if end_ns < start_ns:
        end_ns = start_ns

    input_tokens = to_int(
        row.get("input_tokens")
        if row.get("input_tokens") is not None
        else row.get("prompt_tokens"),
        0,
    )
    output_tokens = to_int(
        row.get("output_tokens")
        if row.get("output_tokens") is not None
        else row.get("completion_tokens"),
        0,
    )
    cost_usd = to_number(
        row.get("cost_usd")
        if row.get("cost_usd") is not None
        else (
            row.get("cost")
            if row.get("cost") is not None
            else row.get("total_cost")
        ),
        0.0,
    )

    # Merge typed ClickHouse attribute maps + JSON extras + resource_attrs + metadata
    attributes: Dict[str, Any] = {}
    for src_key in ("attributes", "attributes_extra", "resource_attrs", "metadata"):
        parsed = parse_json_if_str(row.get(src_key))
        if isinstance(parsed, dict):
            for k, v in parsed.items():
                if v is not None:
                    attributes[str(k)] = v

    attrs_string = parse_json_if_str(row.get("attrs_string"))
    if isinstance(attrs_string, dict):
        for k, v in attrs_string.items():
            if v is not None:
                attributes[str(k)] = str(v)

    attrs_number = parse_json_if_str(row.get("attrs_number"))
    if isinstance(attrs_number, dict):
        for k, v in attrs_number.items():
            if v is not None:
                fval = to_number(v)
                attributes[str(k)] = int(fval) if fval.is_integer() else fval

    attrs_bool = parse_json_if_str(row.get("attrs_bool"))
    if isinstance(attrs_bool, dict):
        for k, v in attrs_bool.items():
            bval = parse_flexible_bool(v)
            if bval is not None:
                attributes[str(k)] = bval

    # Promote FutureAGI scope & gateway columns into attributes as well as top-level
    promoted_fields = (
        ("project_id", "project_id"),
        ("tracer_project_id", "project_id"),
        ("org_id", "org_id"),
        ("organization_id", "org_id"),
        ("workspace_id", "workspace_id"),
        ("service_name", "service_name"),
        ("environment", "environment"),
        ("prompt_name", "prompt_name"),
        ("prompt_version", "prompt_version"),
        ("prompt_version_id", "prompt_version"),
        ("trace_name", "trace_name"),
        ("ttft_ms", "ttft_ms"),
        ("guardrail_triggered", "guardrail_triggered"),
        ("guardrail_policy", "guardrail_policy"),
        ("cache_hit", "cache_hit"),
        ("fallback_used", "fallback_used"),
    )
    out: Dict[str, Any] = {
        "trace_id": trace_id,
        "span_id": span_id,
        "user_id": user_id,
        "session_id": session_id,
        "conversation_id": conversation_id,
        "agent_name": str(row.get("agent_name") or row.get("service_name") or ""),
        "agent_version": str(row.get("agent_version") or ""),
        "name": str(row.get("name") or row.get("span_name") or ""),
        "operation_name": str(row.get("operation_name") or ""),
        "kind": str(
            row.get("kind")
            or row.get("observation_type")
            or row.get("span_kind")
            or row.get("type")
            or "llm"
        ),
        "provider": str(row.get("provider") or row.get("llm_provider") or ""),
        "model": str(row.get("model") or row.get("model_name") or ""),
        "start_ns": start_ns,
        "end_ns": end_ns,
        "status": normalize_status(
            row.get("status") if row.get("status") is not None else row.get("status_code")
        ),
        "status_message": str(row.get("status_message") or ""),
        "finish_reason": str(row.get("finish_reason") or ""),
        "input_tokens": max(0, input_tokens),
        "output_tokens": max(0, output_tokens),
        "cache_read_tokens": max(0, to_int(row.get("cache_read_tokens"), 0)),
        "cache_write_tokens": max(0, to_int(row.get("cache_write_tokens"), 0)),
        "reasoning_tokens": max(0, to_int(row.get("reasoning_tokens"), 0)),
        "cost_usd": cost_usd,
    }
    if parent_span_id:
        out["parent_span_id"] = parent_span_id

    for src_col, dst_key in promoted_fields:
        val = row.get(src_col)
        if val is not None and val != "":
            out.setdefault(dst_key, val)
            attributes.setdefault(dst_key, val)

    # Preserve ClickHouse ReplacingMergeTree & PeerDB LWW versioning / soft-delete metadata!
    ver, peerdb_ver, is_del, peerdb_del = _extract_lww_fields(row)
    effective_ver = ver if ver is not None else peerdb_ver
    if effective_ver is not None:
        out["_version"] = effective_ver
        attributes["_version"] = effective_ver
    if peerdb_ver is not None:
        out["_peerdb_version"] = peerdb_ver
        attributes["_peerdb_version"] = peerdb_ver
    effective_del = is_del if is_del is not None else peerdb_del
    if effective_del is not None:
        out["is_deleted"] = effective_del
        attributes["is_deleted"] = effective_del
    if peerdb_del is not None:
        out["_peerdb_is_deleted"] = peerdb_del
        attributes["_peerdb_is_deleted"] = peerdb_del

    # Map `input` -> `input_text` + `input_messages` (for TrajectDB Merkle-DAG & search indexing)
    if isinstance(row.get("input_messages"), list) and row["input_messages"]:
        out["input_messages"] = row["input_messages"]
    else:
        raw_input = row.get("input_text") if row.get("input_text") is not None else row.get("input")
        if raw_input is not None and raw_input != "":
            parsed_in = parse_json_if_str(raw_input)
            if (
                isinstance(parsed_in, list)
                and parsed_in
                and all(
                    isinstance(m, dict) and ("content" in m or isinstance(m.get("parts"), list))
                    for m in parsed_in
                )
            ):
                # Pass parts through intact for the server's shared message projection.
                out["input_messages"] = [
                    m if isinstance(m.get("parts"), list) else {
                        "role": str(m.get("role") or "user"),
                        "content": (
                            m["content"]
                            if isinstance(m["content"], str)
                            else json.dumps(m["content"], sort_keys=True)
                        ),
                    }
                    for m in parsed_in
                ]
                out["input_text"] = (
                    raw_input
                    if isinstance(raw_input, str)
                    else json.dumps(raw_input, sort_keys=True)
                )
            else:
                in_str = (
                    raw_input
                    if isinstance(raw_input, str)
                    else json.dumps(raw_input, sort_keys=True)
                )
                out["input_text"] = in_str
                out["input_messages"] = [{"role": "user", "content": in_str}]

    # Map `output` -> `output_text`
    raw_output = row.get("output_text") if row.get("output_text") is not None else row.get("output")
    if raw_output is not None and raw_output != "":
        out["output_text"] = (
            raw_output if isinstance(raw_output, str) else json.dumps(raw_output, sort_keys=True)
        )

    for opt_field in (
        "tool_name",
        "tool_args",
        "tool_result",
        "experiment_id",
        "dataset_item_id",
        "generation_id",
        "rollout_group_id",
    ):
        val = row.get(opt_field)
        if val is not None and val != "":
            out[opt_field] = val if isinstance(val, str) else json.dumps(val, sort_keys=True)

    tags = parse_json_if_str(row.get("tags"))
    if isinstance(tags, list) and tags:
        out["tags"] = [str(t) for t in tags if t is not None]

    if attributes:
        out["attributes"] = attributes
    return out


def _score_name(row: Dict[str, Any], default: str) -> str:
    for key in (
        "name",
        "eval_name",
        "eval_type_id",
        "label_id",
        "metric_name",
        "custom_eval_config_id",
    ):
        val = row.get(key)
        if val:
            text = str(val).strip()
            if text:
                return text
    return default


def _first_non_empty_str(row: Dict[str, Any], keys: Sequence[str], default: str) -> str:
    for key in keys:
        val = row.get(key)
        if val:
            text = str(val).strip()
            if text:
                return text
    return default


def _is_human_score_row(kind: str, row: Dict[str, Any]) -> bool:
    if kind == "annotations":
        return True
    src = str(row.get("source") or row.get("score_source") or "").strip().lower()
    dtype = str(row.get("data_type") or "").strip().upper()
    return src in ("human", "annotation") or dtype == "ANNOTATION"


def _is_nil_or_zero_hex(val: Any) -> bool:
    if val is None:
        return True
    s = str(val).strip()
    if not s:
        return True
    cleaned = s.replace("-", "")
    return bool(cleaned) and all(ch == "0" for ch in cleaned)


ZERO_TRACE_ID = "0" * 32


def _has_trace_or_session(mapped: Dict[str, Any]) -> bool:
    """Return True iff mapped score/annotation has a non-empty, non-zero trace_id or session_id."""
    if not _is_nil_or_zero_hex(mapped.get("trace_id")):
        return True
    sess = mapped.get("session_id")
    if sess is None or str(sess).strip() == "":
        sess = mapped.get("trace_session_id")
    return not _is_nil_or_zero_hex(sess)


def _zero_trace_annotation_payload(mapped: Dict[str, Any]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "trace_id": ZERO_TRACE_ID,
        "name": mapped.get("name") or "annotation",
        "annotator": mapped.get("evaluator_version") or "human",
        "comment": mapped.get("rationale") or "",
    }
    if mapped.get("score_id"):
        payload["annotation_id"] = mapped["score_id"]
    if mapped.get("created_ns") is not None:
        payload["created_ns"] = mapped["created_ns"]
    if mapped.get("span_id"):
        payload["span_id"] = mapped["span_id"]
    if mapped.get("value_cat") is not None:
        payload["label"] = mapped["value_cat"]
    elif isinstance(mapped.get("value_bool"), bool):
        payload["label"] = "true" if mapped["value_bool"] else "false"
    if mapped.get("value_num") is not None:
        payload["score"] = mapped["value_num"]
    for extra_key in (
        "project_id",
        "org_id",
        "workspace_id",
        "session_id",
        "_version",
        "_peerdb_version",
    ):
        if mapped.get(extra_key) is not None:
            payload[extra_key] = mapped[extra_key]
    return payload


def map_clickhouse_annotation(row: Dict[str, Any]) -> Dict[str, Any]:
    """Map a ClickHouse `annotations` or human `scores` row into `/api/v1/scores` payload."""
    payload = map_clickhouse_score(row)
    if "score_id" not in payload and row.get("annotation_id"):
        payload["score_id"] = str(row["annotation_id"])
    payload["source"] = "HUMAN"
    payload["name"] = _score_name(row, "annotation")
    payload["evaluator_version"] = _first_non_empty_str(
        row,
        ("annotator", "annotator_id", "author", "evaluator_version"),
        "human",
    )
    payload["rationale"] = str(
        row.get("comment")
        or row.get("rationale")
        or row.get("reason")
        or row.get("eval_explanation")
        or row.get("notes")
        or ""
    )

    label = (
        row.get("label")
        or row.get("value_cat")
        or row.get("string_value")
        or row.get("output_str")
    )
    value_cat: Optional[str] = str(label) if label is not None and str(label) != "" else None
    score_val = (
        row.get("score")
        if row.get("score") is not None
        else (
            row.get("value_num")
            if row.get("value_num") is not None
            else (
                row.get("output_float")
                if row.get("output_float") is not None
                else row.get("value")
            )
        )
    )
    used_raw_value = (
        row.get("score") is None
        and row.get("value_num") is None
        and row.get("output_float") is None
        and row.get("value") is not None
    )
    value_num: Optional[float] = None
    if score_val is not None and score_val != "" and not isinstance(score_val, bool):
        try:
            value_num = float(score_val)
        except (ValueError, TypeError):
            if value_cat is None:
                value_cat = str(score_val)
            else:
                used_raw_value = False
    else:
        used_raw_value = False

    if value_cat is not None:
        payload["value_cat"] = value_cat
    if value_num is not None:
        payload["value_num"] = value_num
    if used_raw_value:
        payload.pop("value", None)

    if value_cat is not None:
        low = value_cat.lower()
        if low in ("pass", "good", "thumbs_up", "true", "positive"):
            payload["value_bool"] = True
        elif low in ("fail", "bad", "thumbs_down", "false", "negative"):
            payload["value_bool"] = False

    _, _, is_del, peerdb_del = _extract_lww_fields(row)
    if bool(is_del) or bool(peerdb_del):
        payload["is_deleted"] = True

    return payload


def map_clickhouse_score(row: Dict[str, Any]) -> Dict[str, Any]:
    """Map a FutureAGI ClickHouse `scores`/`tracer_eval_logger_v2`/`model_hub_score` row."""
    payload: Dict[str, Any] = {
        "score_id": str(row.get("score_id") or row.get("id") or ""),
        "trace_id": canonical_hex_id(row.get("trace_id"), 32),
        "name": _score_name(row, "score"),
        "source": str(
            row.get("source")
            or row.get("score_source")
            or row.get("eval_source")
            or ("human" if (row.get("annotator_id") or row.get("annotator")) else "heuristic")
        ),
        "evaluator_version": str(
            row.get("evaluator_version")
            or row.get("custom_eval_config_id")
            or row.get("config_id")
            or row.get("annotator_id")
            or "v1"
        ),
        "rationale": str(
            row.get("rationale")
            or row.get("comment")
            or row.get("reason")
            or row.get("eval_explanation")
            or row.get("notes")
            or ""
        ),
    }
    if not payload["score_id"]:
        payload.pop("score_id")
    if not payload["trace_id"]:
        payload.pop("trace_id")
    span_id = canonical_hex_id(
        row.get("span_id") or row.get("observation_id") or row.get("observation_span_id"),
        16,
    )
    if span_id:
        payload["span_id"] = span_id

    # Preserve FutureAGI tenant scope & metadata columns (`project_id`, `session_id`, `annotator_id`, etc.)
    for src_col, dst_col in (
        ("project_id", "project_id"),
        ("tracer_project_id", "project_id"),
        ("org_id", "org_id"),
        ("organization_id", "org_id"),
        ("workspace_id", "workspace_id"),
        ("session_id", "session_id"),
        ("trace_session_id", "session_id"),
        ("custom_eval_config_id", "custom_eval_config_id"),
        ("target_type", "target_type"),
        ("annotator_id", "annotator_id"),
        ("annotator", "annotator"),
    ):
        val = row.get(src_col)
        if val is not None and str(val) != "":
            payload.setdefault(dst_col, str(val))

    for key in ("value_num", "output_float", "score", "numeric_value"):
        if row.get(key) is not None and row.get(key) != "":
            try:
                payload["value_num"] = float(row[key])
                break
            except (ValueError, TypeError):
                pass
    for key in ("value_bool", "output_bool", "passed", "pass"):
        bval = parse_flexible_bool(row.get(key))
        if bval is not None:
            payload["value_bool"] = bval
            break
    for key in ("value_cat", "string_value", "output_str", "label"):
        if row.get(key) is not None and str(row[key]) != "":
            payload["value_cat"] = str(row[key])
            break
    if (
        "value_num" not in payload
        and "value_bool" not in payload
        and "value_cat" not in payload
        and row.get("value") is not None
    ):
        payload["value"] = row["value"]

    created_ns = parse_timestamp_to_ns(
        row.get("created_ns") or row.get("created_at") or row.get("timestamp") or row.get("start_time")
    )
    if created_ns is not None:
        payload["created_ns"] = created_ns

    ver, peerdb_ver, is_del, peerdb_del = _extract_lww_fields(row)
    effective_ver = ver if ver is not None else peerdb_ver
    # Match server EvalScore version precedence: `version_ns` -> `_version`/`_peerdb_version` -> `updated_at`.
    explicit_version_ns = parse_optional_u64(row.get("version_ns"))
    if explicit_version_ns is None:
        explicit_version_ns = parse_timestamp_to_ns(row.get("version_ns"))
    if explicit_version_ns is not None:
        payload["version_ns"] = explicit_version_ns
    elif effective_ver is not None:
        payload["version_ns"] = effective_ver
    else:
        updated_version_ns = parse_timestamp_to_ns(row.get("updated_at"))
        if updated_version_ns is not None:
            payload["version_ns"] = updated_version_ns

    if effective_ver is not None:
        payload["_version"] = effective_ver
    if peerdb_ver is not None:
        payload["_peerdb_version"] = peerdb_ver
    if is_del is not None or peerdb_del is not None:
        payload["is_deleted"] = bool(is_del) or bool(peerdb_del)
    if peerdb_del is not None:
        payload["_peerdb_is_deleted"] = peerdb_del

    for opt in ("experiment_id", "dataset_item_id", "dataset_run_id", "dataset_row_id"):
        if row.get(opt):
            payload[opt] = str(row[opt])
    return payload


class CheckpointJournal:
    """Durable SQLite WAL checkpoint store with keyset cursor persistence for crash-resumable migration."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA busy_timeout=10000;")
        self._init_schema()
        self._harden_permissions()

    def _harden_permissions(self) -> None:
        if self.db_path == ":memory:":
            return
        for suffix in ("", "-wal", "-shm"):
            p = f"{self.db_path}{suffix}"
            if os.path.exists(p):
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_meta (
                    meta_key   TEXT PRIMARY KEY,
                    meta_value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS checkpoints (
                    table_name       TEXT NOT NULL,
                    partition_key    TEXT NOT NULL,
                    batch_offset     INTEGER NOT NULL,
                    rows_migrated    INTEGER NOT NULL DEFAULT 0,
                    status           TEXT NOT NULL,
                    sha256_batch     TEXT NOT NULL DEFAULT '',
                    idempotency_key  TEXT NOT NULL DEFAULT '',
                    last_ts          TEXT NOT NULL DEFAULT '',
                    last_id          TEXT NOT NULL DEFAULT '',
                    error_message    TEXT NOT NULL DEFAULT '',
                    left_out_live          INTEGER NOT NULL DEFAULT 0,
                    left_out_deleted       INTEGER NOT NULL DEFAULT 0,
                    zero_trace_annotations INTEGER NOT NULL DEFAULT 0,
                    updated_at             TEXT NOT NULL,
                    PRIMARY KEY (table_name, partition_key, batch_offset)
                );

                CREATE TABLE IF NOT EXISTS partition_state (
                    table_name      TEXT NOT NULL,
                    partition_key   TEXT NOT NULL,
                    total_rows      INTEGER NOT NULL DEFAULT 0,
                    rows_migrated   INTEGER NOT NULL DEFAULT 0,
                    last_ts         TEXT NOT NULL DEFAULT '',
                    last_id         TEXT NOT NULL DEFAULT '',
                    status          TEXT NOT NULL,
                    updated_at      TEXT NOT NULL,
                    PRIMARY KEY (table_name, partition_key)
                );

                CREATE TABLE IF NOT EXISTS deleted_no_trace_ids (
                    table_name    TEXT NOT NULL,
                    partition_key TEXT NOT NULL,
                    batch_offset  INTEGER NOT NULL,
                    row_idx       INTEGER NOT NULL,
                    score_id      TEXT NOT NULL,
                    resolved      INTEGER NOT NULL DEFAULT 0,
                    is_live       INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (table_name, partition_key, batch_offset, row_idx)
                );

                CREATE INDEX IF NOT EXISTS idx_checkpoints_status
                    ON checkpoints (table_name, partition_key, status);

                CREATE INDEX IF NOT EXISTS idx_deleted_no_trace_table_resolved
                    ON deleted_no_trace_ids (table_name, resolved);
                """
            )
            # Backwards-compatible migration for existing checkpoint DBs without keyset or left-out columns
            for tbl in ("checkpoints", "partition_state"):
                cols = {
                    r[1] for r in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                }
                if "last_ts" not in cols:
                    self._conn.execute(f"ALTER TABLE {tbl} ADD COLUMN last_ts TEXT NOT NULL DEFAULT ''")
                if "last_id" not in cols:
                    self._conn.execute(f"ALTER TABLE {tbl} ADD COLUMN last_id TEXT NOT NULL DEFAULT ''")
                if tbl == "checkpoints":
                    if "left_out_live" not in cols:
                        self._conn.execute(
                            "ALTER TABLE checkpoints ADD COLUMN left_out_live INTEGER NOT NULL DEFAULT 0"
                        )
                    if "left_out_deleted" not in cols:
                        self._conn.execute(
                            "ALTER TABLE checkpoints ADD COLUMN left_out_deleted INTEGER NOT NULL DEFAULT 0"
                        )
                    if "zero_trace_annotations" not in cols:
                        self._conn.execute(
                            "ALTER TABLE checkpoints ADD COLUMN zero_trace_annotations INTEGER NOT NULL DEFAULT 0"
                        )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def bind_or_verify_scope(
        self, ch_database: str, effective_cutoff_ts: str, resume: bool
    ) -> None:
        """Bind `(ch_database, effective_cutoff_ts)` in checkpoint metadata and fail closed on mismatch when resuming."""
        with self._lock:
            rows = dict(
                self._conn.execute("SELECT meta_key, meta_value FROM checkpoint_meta").fetchall()
            )
            has_existing = "ch_database" in rows or "effective_cutoff_ts" in rows
            if resume and has_existing:
                prev_db = rows.get("ch_database", "")
                prev_cutoff = rows.get("effective_cutoff_ts", "")
                if prev_db != ch_database or prev_cutoff != effective_cutoff_ts:
                    raise ValueError(
                        "Checkpoint scope mismatch: checkpoint DB is bound to "
                        f"(ch_database={prev_db!r}, effective_cutoff_ts={prev_cutoff!r}), "
                        f"cannot resume with (ch_database={ch_database!r}, effective_cutoff_ts={effective_cutoff_ts!r})"
                    )
            else:
                has_progress = bool(
                    self._conn.execute("SELECT 1 FROM partition_state LIMIT 1").fetchone()
                    or self._conn.execute("SELECT 1 FROM checkpoints LIMIT 1").fetchone()
                )
                if not resume:
                    # A non-resume run starts fresh: clear any prior partition/batch state in the
                    # same transaction before stamping `timestamp_tz_mode='utc_iso_v1'`, so an
                    # interrupted non-resume restart on a legacy checkpoint DB cannot leave
                    # pre-UTC completed day keys behind under the UTC marker.
                    self._conn.execute("DELETE FROM partition_state")
                    self._conn.execute("DELETE FROM checkpoints")
                    self._conn.execute("DELETE FROM deleted_no_trace_ids")
                    self._conn.execute(
                        "DELETE FROM checkpoint_meta WHERE meta_key LIKE 'legacy_unfinished:%'"
                    )
                self._conn.execute(
                    "INSERT INTO checkpoint_meta (meta_key, meta_value) VALUES ('ch_database', ?) "
                    "ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
                    (ch_database,),
                )
                self._conn.execute(
                    "INSERT INTO checkpoint_meta (meta_key, meta_value) VALUES ('effective_cutoff_ts', ?) "
                    "ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
                    (effective_cutoff_ts,),
                )
                if not resume or not has_progress:
                    self._conn.execute(
                        "INSERT INTO checkpoint_meta (meta_key, meta_value) "
                        "VALUES ('timestamp_tz_mode', 'utc_iso_v1') "
                        "ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value"
                    )
                self._conn.commit()
        self._harden_permissions()

    def is_utc_journal(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT meta_value FROM checkpoint_meta WHERE meta_key = 'timestamp_tz_mode'"
            ).fetchone()
            return bool(row and row[0] == "utc_iso_v1")

    def has_table_progress(self, table_name: str) -> bool:
        with self._lock:
            if self._conn.execute(
                "SELECT 1 FROM partition_state WHERE table_name = ? LIMIT 1",
                (table_name,),
            ).fetchone():
                return True
            return bool(
                self._conn.execute(
                    "SELECT 1 FROM checkpoints WHERE table_name = ? LIMIT 1",
                    (table_name,),
                ).fetchone()
            )

    def is_partition_completed(self, table_name: str, partition_key: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM partition_state WHERE table_name = ? AND partition_key = ?",
                (table_name, partition_key),
            ).fetchone()
            return bool(row and row[0] == "completed")

    def upsert_partition(
        self,
        table_name: str,
        partition_key: str,
        total_rows: int,
        status: str,
        last_ts: str = "",
        last_id: str = "",
    ) -> None:
        with self._lock:
            migrated = self._conn.execute(
                "SELECT COALESCE(SUM(rows_migrated), 0) FROM checkpoints "
                "WHERE table_name = ? AND partition_key = ? AND status = 'completed'",
                (table_name, partition_key),
            ).fetchone()[0]
            self._conn.execute(
                """
                INSERT INTO partition_state
                    (table_name, partition_key, total_rows, rows_migrated, last_ts, last_id, status, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(table_name, partition_key) DO UPDATE SET
                    total_rows = MAX(partition_state.total_rows, excluded.total_rows),
                    rows_migrated = excluded.rows_migrated,
                    last_ts = CASE WHEN excluded.last_ts != '' THEN excluded.last_ts ELSE partition_state.last_ts END,
                    last_id = CASE WHEN excluded.last_id != '' THEN excluded.last_id ELSE partition_state.last_id END,
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (table_name, partition_key, total_rows, migrated, last_ts, last_id, status, utc_now_iso()),
            )
            if status == "completed":
                self._conn.execute(
                    "DELETE FROM checkpoint_meta WHERE meta_key = ?",
                    (f"legacy_unfinished:{table_name}:{partition_key}",),
                )
            self._conn.commit()

    def get_batch(
        self, table_name: str, partition_key: str, batch_offset: int
    ) -> Optional[Tuple[str, int, str, str, str]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT status, rows_migrated, sha256_batch, last_ts, last_id FROM checkpoints "
                "WHERE table_name = ? AND partition_key = ? AND batch_offset = ?",
                (table_name, partition_key, batch_offset),
            ).fetchone()
            if not row:
                return None
            return (str(row[0]), int(row[1]), str(row[2]), str(row[3]), str(row[4]))

    def get_batch_idempotency_key(
        self, table_name: str, partition_key: str, batch_offset: int
    ) -> Optional[Tuple[str, str]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT status, idempotency_key FROM checkpoints "
                "WHERE table_name = ? AND partition_key = ? AND batch_offset = ?",
                (table_name, partition_key, batch_offset),
            ).fetchone()
            if not row:
                return None
            return (str(row[0]), str(row[1]))

    def count_legacy_completed_batches(
        self, table_name: str, partition_key: Optional[str] = None
    ) -> int:
        with self._lock:
            if partition_key is None:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM checkpoints "
                    "WHERE table_name = ? AND status = 'completed' AND idempotency_key LIKE 'chmig:%'",
                    (table_name,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM checkpoints "
                    "WHERE table_name = ? AND partition_key = ? AND status = 'completed' "
                    "AND idempotency_key LIKE 'chmig:%'",
                    (table_name, partition_key),
                ).fetchone()
            return int(row[0]) if row else 0

    def has_or_mark_unfinished_legacy_partition(
        self, table_name: str, partition_key: str
    ) -> bool:
        """Return True if this partition has (or previously had) an unfinished legacy `chmig:` batch.

        Stamps a per-partition marker in `checkpoint_meta` so resuming with a smaller `--batch-size`
        cannot overwrite the legacy row at an earlier offset and slip past the guard on later
        offsets or subsequent `--resume` attempts. Cleared once the partition completes.
        """
        meta_key = f"legacy_unfinished:{table_name}:{partition_key}"
        with self._lock:
            marked = self._conn.execute(
                "SELECT 1 FROM checkpoint_meta WHERE meta_key = ? LIMIT 1",
                (meta_key,),
            ).fetchone()
            if marked is not None:
                return True
            row = self._conn.execute(
                "SELECT 1 FROM checkpoints "
                "WHERE table_name = ? AND partition_key = ? AND status != 'completed' "
                "AND idempotency_key LIKE 'chmig:%' LIMIT 1",
                (table_name, partition_key),
            ).fetchone()
            if row is not None:
                self._conn.execute(
                    "INSERT INTO checkpoint_meta (meta_key, meta_value) VALUES (?, '1') "
                    "ON CONFLICT(meta_key) DO UPDATE SET meta_value = '1'",
                    (meta_key,),
                )
                self._conn.commit()
                return True
            return False

    def record_batch(
        self,
        table_name: str,
        partition_key: str,
        batch_offset: int,
        rows_migrated: int,
        status: str,
        sha256_batch: str,
        idempotency_key: str,
        last_ts: str = "",
        last_id: str = "",
        error_message: str = "",
        left_out_live: int = 0,
        left_out_deleted: int = 0,
        zero_trace_annotations: int = 0,
        deleted_no_trace_ids: Optional[Sequence[str]] = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO checkpoints
                    (table_name, partition_key, batch_offset, rows_migrated, status,
                     sha256_batch, idempotency_key, last_ts, last_id, error_message,
                     left_out_live, left_out_deleted, zero_trace_annotations, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(table_name, partition_key, batch_offset) DO UPDATE SET
                    rows_migrated = excluded.rows_migrated,
                    status = excluded.status,
                    sha256_batch = excluded.sha256_batch,
                    idempotency_key = excluded.idempotency_key,
                    last_ts = excluded.last_ts,
                    last_id = excluded.last_id,
                    error_message = excluded.error_message,
                    left_out_live = excluded.left_out_live,
                    left_out_deleted = excluded.left_out_deleted,
                    zero_trace_annotations = excluded.zero_trace_annotations,
                    updated_at = excluded.updated_at
                """,
                (
                    table_name,
                    partition_key,
                    batch_offset,
                    rows_migrated,
                    status,
                    sha256_batch,
                    idempotency_key,
                    last_ts,
                    last_id,
                    sanitize_error_body(error_message, max_len=300),
                    int(left_out_live),
                    int(left_out_deleted),
                    int(zero_trace_annotations),
                    utc_now_iso(),
                ),
            )
            if status == "completed" and deleted_no_trace_ids is not None:
                self._conn.execute(
                    "DELETE FROM deleted_no_trace_ids "
                    "WHERE table_name = ? AND partition_key = ? AND batch_offset = ?",
                    (table_name, partition_key, batch_offset),
                )
                if deleted_no_trace_ids:
                    self._conn.executemany(
                        "INSERT INTO deleted_no_trace_ids "
                        "(table_name, partition_key, batch_offset, row_idx, score_id, resolved, is_live) "
                        "VALUES (?, ?, ?, ?, ?, 0, 0)",
                        [
                            (table_name, partition_key, batch_offset, idx, str(sid))
                            for idx, sid in enumerate(deleted_no_trace_ids)
                        ],
                    )
            self._conn.commit()

    def get_unresolved_deleted_no_trace_ids(self, table_name: str) -> List[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT score_id FROM deleted_no_trace_ids "
                "WHERE table_name = ? AND resolved = 0 "
                "ORDER BY partition_key, batch_offset, row_idx",
                (table_name,),
            ).fetchall()
        return [str(r[0]) for r in rows]

    def mark_deleted_no_trace_chunk_resolved(
        self,
        table_name: str,
        checked_ids: Sequence[str],
        live_ids: Set[str],
    ) -> Tuple[int, int]:
        """Atomically mark unresolved rows for `checked_ids` resolved and return (live_cnt, deleted_cnt)."""
        if not checked_ids:
            return (0, 0)
        with self._lock:
            live_cnt = 0
            deleted_cnt = 0
            for sid in checked_ids:
                is_live = 1 if (sid and sid in live_ids) else 0
                cur = self._conn.execute(
                    "UPDATE deleted_no_trace_ids SET resolved = 1, is_live = ? "
                    "WHERE table_name = ? AND resolved = 0 AND score_id = ?",
                    (is_live, table_name, sid),
                )
                if is_live:
                    live_cnt += cur.rowcount
                else:
                    deleted_cnt += cur.rowcount
            self._conn.commit()
        return (live_cnt, deleted_cnt)

    def left_out_counts(self, table_name: str) -> Tuple[int, int]:
        with self._lock:
            ckpt = self._conn.execute(
                "SELECT COALESCE(SUM(left_out_live), 0), COALESCE(SUM(left_out_deleted), 0) "
                "FROM checkpoints WHERE table_name = ? AND status = 'completed'",
                (table_name,),
            ).fetchone()
            resolved = self._conn.execute(
                "SELECT "
                "COALESCE(SUM(CASE WHEN is_live = 1 THEN 1 ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN is_live = 0 THEN 1 ELSE 0 END), 0) "
                "FROM deleted_no_trace_ids WHERE table_name = ? AND resolved = 1",
                (table_name,),
            ).fetchone()
        lo_live = (int(ckpt[0]) if ckpt else 0) + (int(resolved[0]) if resolved else 0)
        lo_del = (int(ckpt[1]) if ckpt else 0) + (int(resolved[1]) if resolved else 0)
        return (lo_live, lo_del)

    def zero_trace_annotation_count(self, table_name: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(zero_trace_annotations), 0) "
                "FROM checkpoints WHERE table_name = ? AND status = 'completed'",
                (table_name,),
            ).fetchone()
        return int(row[0]) if row else 0

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT table_name, status, COUNT(*), COALESCE(SUM(rows_migrated), 0), "
                "COALESCE(SUM(left_out_live), 0), COALESCE(SUM(left_out_deleted), 0), "
                "COALESCE(SUM(zero_trace_annotations), 0) "
                "FROM checkpoints GROUP BY table_name, status"
            ).fetchall()
        out: Dict[str, Any] = {}
        for tbl, st, cnt, migrated, lo_live, lo_del, zt_ann in rows:
            out.setdefault(tbl, {})[st] = {
                "batches": int(cnt),
                "rows": int(migrated),
                "left_out_live": int(lo_live),
                "left_out_deleted": int(lo_del),
                "zero_trace_annotations": int(zt_ann),
            }
        return out


class ClickHouseClient:
    """Safe, read-only, bounded ClickHouse HTTP JSONEachRow client with FINAL + keyset pagination."""

    def __init__(
        self,
        base_url: str,
        database: str = "default",
        user: str = "",
        password: str = "",
        max_bytes_per_query: int = DEFAULT_MAX_BYTES_PER_QUERY,
        max_execution_time: int = DEFAULT_MAX_EXECUTION_TIME,
        timeout_secs: float = 30.0,
        max_retries: int = 5,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.database = database
        self.user = user
        self.password = password
        self.max_bytes_per_query = max(1, int(max_bytes_per_query))
        self.max_execution_time = max(1, int(max_execution_time))
        self.timeout_secs = max(1.0, float(timeout_secs))
        self.max_retries = max(1, int(max_retries))

    def _headers(self) -> Dict[str, str]:
        # Credentials go only in X-ClickHouse-User / X-ClickHouse-Key. ClickHouse rejects a request
        # that also carries an Authorization header (Code 516), so never add HTTP Basic here.
        hdrs = {"Content-Type": "text/plain; charset=utf-8", "Accept": "application/x-ndjson"}
        if self.user:
            hdrs["X-ClickHouse-User"] = self.user
        if self.password:
            hdrs["X-ClickHouse-Key"] = self.password
        return hdrs

    def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
        clean_sql = sql.strip().rstrip(";")
        bounded_sql = (
            f"{clean_sql} "
            f"SETTINGS max_execution_time={self.max_execution_time}, "
            f"max_bytes_to_read={self.max_bytes_per_query}, "
            f"date_time_output_format='iso' "
            f"FORMAT JSONEachRow"
        )
        qs = urllib.parse.urlencode(
            {
                "database": self.database,
                "readonly": "1",
                "max_execution_time": str(self.max_execution_time),
                "max_bytes_to_read": str(self.max_bytes_per_query),
                "session_timezone": "UTC",
                "date_time_output_format": "iso",
            }
        )
        url = f"{self.base_url}/?{qs}"
        body = bounded_sql.encode("utf-8")

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries):
            req = urllib.request.Request(url, data=body, headers=self._headers(), method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                rows: List[Dict[str, Any]] = []
                for line in raw.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    rows.append(json.loads(line))
                return rows
            except urllib.error.HTTPError as e:
                err_body = sanitize_error_body(e.read().decode("utf-8", errors="replace"))
                last_err = RuntimeError(f"ClickHouse HTTP {e.code}: {err_body}")
                if e.code in (429, 500, 502, 503, 504) and attempt + 1 < self.max_retries:
                    delay = min(10.0, 0.2 * (2 ** attempt))
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    if retry_after:
                        try:
                            delay = max(delay, min(30.0, float(retry_after)))
                        except ValueError:
                            pass
                    time.sleep(delay)
                    continue
                raise last_err from e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = e
                if attempt + 1 < self.max_retries:
                    time.sleep(min(10.0, 0.2 * (2 ** attempt)))
                    continue
                raise RuntimeError(f"ClickHouse connection failed: {e}") from e
        raise RuntimeError(f"ClickHouse query failed: {last_err}")

    def get_table_column_types(self, table: str) -> List[Tuple[str, str, str]]:
        """Inspect ClickHouse system.columns for a table.

        Returns `(name, type, default_kind)` per column in position order, or [] if unavailable.
        `default_kind` is upper-cased ('' for ordinary columns).
        """
        validate_sql_ident(table, "table")
        db_lit = escape_sql_literal(self.database)
        tbl_lit = escape_sql_literal(table)
        try:
            rows = self.query_json_each_row(
                f"SELECT name, type, default_kind FROM system.columns "
                f"WHERE database = '{db_lit}' AND table = '{tbl_lit}' "
                f"ORDER BY position ASC"
            )
        except Exception as exc:
            LOG.debug("system.columns lookup unavailable for %s: %s", table, exc)
            return []
        out: List[Tuple[str, str, str]] = []
        for r in rows:
            name = str(r.get("name") or "").strip()
            if not name:
                continue
            out.append(
                (
                    name,
                    str(r.get("type") or "").strip(),
                    str(r.get("default_kind") or "").strip().upper(),
                )
            )
        return out

    def get_table_columns(self, table: str) -> List[str]:
        """Inspect ClickHouse system.columns for a table; returns [] if unavailable."""
        return [name for name, _, _ in self.get_table_column_types(table)]

    def get_table_sorting_key(self, table: str) -> List[str]:
        """Inspect ClickHouse system.tables.sorting_key for deterministic pagination ordering."""
        validate_sql_ident(table, "table")
        db_lit = escape_sql_literal(self.database)
        tbl_lit = escape_sql_literal(table)
        try:
            rows = self.query_json_each_row(
                f"SELECT sorting_key FROM system.tables "
                f"WHERE database = '{db_lit}' AND name = '{tbl_lit}' "
                f"LIMIT 1"
            )
            if not rows:
                return []
            raw_sk = str(rows[0].get("sorting_key") or "").strip()
            if not raw_sk:
                return []
            cols: List[str] = []
            for part in raw_sk.split(","):
                cand = part.strip().strip("`\"")
                if SQL_IDENT_RE.match(cand) and cand not in cols:
                    cols.append(cand)
            return cols
        except Exception as exc:
            LOG.debug("system.tables sorting_key lookup unavailable for %s: %s", table, exc)
            return []

    def discover_partitions(
        self,
        table: str,
        effective_cutoff_ts: str = "",
        cutoff_ts_col: str = "",
    ) -> Tuple[str, List[Tuple[str, int]]]:
        """Discover partitions via system.parts -> toDate(start_time) -> single 'all' fallback.

        Returns `(partition_mode, [(partition_key, total_rows), ...])` where `partition_mode` is
        one of `'partition_id'`, `'date'`, or `'all'`.
        """
        validate_sql_ident(table, "table")
        kind = table_kind(table)
        db_lit = escape_sql_literal(self.database)
        tbl_lit = escape_sql_literal(table)
        cutoff_pred = cutoff_predicate_for_table(table, effective_cutoff_ts, cutoff_ts_col)
        cutoff_where = f"WHERE {cutoff_pred}" if cutoff_pred else ""

        # 1. Preferred: ClickHouse system.parts active partitions (zero data scan)
        try:
            parts = self.query_json_each_row(
                f"SELECT partition_id AS partition_key, sum(rows) AS total_rows "
                f"FROM system.parts "
                f"WHERE active = 1 AND database = '{db_lit}' AND table = '{tbl_lit}' "
                f"GROUP BY partition_key ORDER BY partition_key ASC"
            )
            parsed_parts: List[Tuple[str, int]] = []
            for p in parts:
                pk = str(p.get("partition_key") or "").strip()
                cnt = to_int(p.get("total_rows"), 0)
                if pk and cnt > 0:
                    parsed_parts.append((pk, cnt))
            if parsed_parts:
                if len(parsed_parts) == 1 and parsed_parts[0][0] in ("all", "tuple()"):
                    return ("all", [("all", parsed_parts[0][1])])
                return ("partition_id", parsed_parts)
        except Exception as exc:
            LOG.debug("system.parts discovery unavailable for %s: %s", table, exc)

        # 2. Fallback: day partitions on start_time (for span tables)
        if kind == "spans":
            try:
                day_parts = self.query_json_each_row(
                    f"SELECT toString(toDate(start_time)) AS partition_key, count() AS total_rows "
                    f"FROM `{table}` FINAL {cutoff_where} GROUP BY partition_key ORDER BY partition_key ASC"
                )
                parsed_days = [
                    (str(p.get("partition_key") or "").strip(), to_int(p.get("total_rows"), 0))
                    for p in day_parts
                    if p.get("partition_key") and to_int(p.get("total_rows"), 0) > 0
                ]
                if parsed_days:
                    return ("date", parsed_days)
            except Exception as exc:
                LOG.debug("toDate(start_time) partition discovery failed for %s: %s", table, exc)

        # 3. Universal fallback: single logical partition 'all'
        cnt_rows = self.query_json_each_row(
            f"SELECT count() AS total_rows FROM `{table}` FINAL {cutoff_where}"
        )
        total = to_int(cnt_rows[0].get("total_rows"), 0) if cnt_rows else 0
        if total == 0:
            return ("all", [])
        return ("all", [("all", total)])

    def fetch_batch_keyset(
        self,
        table: str,
        partition_mode: str,
        partition_key: str,
        batch_size: int,
        last_ts: str = "",
        last_id: str = "",
        batch_offset: int = 0,
        effective_cutoff_ts: str = "",
        cutoff_ts_col: str = "",
        custom_keyset_col: str = "",
        custom_order_cols: Sequence[str] = (),
        custom_tiebreak_cols: Sequence[Tuple[str, str]] = (),
        custom_order_col_types: Optional[Mapping[str, str]] = None,
        span_start_time_type: str = "",
    ) -> List[Dict[str, Any]]:
        """Fetch the next batch using ClickHouse `FINAL` and drift-free keyset/deterministic pagination.

        For custom tables without `id`, the keyset cursor covers `custom_order_cols` and
        `custom_tiebreak_cols` (`(name, ClickHouse type)` pairs, see `custom_tiebreak_columns`)
        are appended to ORDER BY, so rows that tie on the keyset come back in the same order on
        every query and `OFFSET tie_skip` skips exactly the rows already sent.
        """
        validate_sql_ident(table, "table")
        kind = table_kind(table)
        pk_lit = escape_sql_literal(partition_key)

        predicates: List[str] = []
        if partition_mode == "partition_id":
            predicates.append(f"_partition_id = '{pk_lit}'")
        elif partition_mode == "date":
            predicates.append(f"toString(toDate(start_time)) = '{pk_lit}'")

        cutoff_pred = cutoff_predicate_for_table(table, effective_cutoff_ts, cutoff_ts_col)
        if cutoff_pred:
            predicates.append(cutoff_pred)

        offset_clause = ""
        if kind == "spans":
            if last_ts or last_id:
                id_lit = escape_sql_literal(last_id)
                span_ts_type = span_start_time_type.strip()
                is_datetime_col = (
                    bool(_CH_DATETIME_TYPE_RE.match(span_ts_type))
                    if span_ts_type
                    else bool(
                        last_ts
                        and not INT_STR_RE.match(last_ts.strip())
                        and not DEC_STR_RE.match(last_ts.strip())
                    )
                )
                if is_datetime_col and last_ts:
                    if (
                        not _has_explicit_tz_offset(last_ts)
                        and parse_timestamp_to_signed_ns(last_ts) is not None
                    ):
                        raise ValueError(
                            f"Refusing offset-less DateTime/DateTime64 cursor {last_ts!r} for "
                            f"{table!r}.start_time: cursors must carry an explicit UTC/timezone "
                            "offset (e.g. 'Z'). Restart without --resume or with a fresh "
                            "checkpoint DB."
                        )
                    ts_expr = _format_ch_utc_datetime64_expr(last_ts)
                    if ts_expr is not None:
                        predicates.append(
                            f"(start_time > {ts_expr} OR (start_time = {ts_expr} AND id > '{id_lit}'))"
                        )
                    else:
                        ts_lit = escape_sql_literal(last_ts)
                        predicates.append(f"(start_time, id) > ('{ts_lit}', '{id_lit}')")
                elif (
                    span_ts_type
                    and _CH_INT_TYPE_RE.match(span_ts_type)
                    and INT_STR_RE.match(last_ts.strip())
                ):
                    predicates.append(f"(start_time, id) > ({int(last_ts.strip())}, '{id_lit}')")
                else:
                    ts_lit = escape_sql_literal(last_ts)
                    predicates.append(f"(start_time, id) > ('{ts_lit}', '{id_lit}')")
            order_clause = "ORDER BY start_time ASC, id ASC"
        elif kind in ("scores", "annotations"):
            if last_id:
                id_lit = escape_sql_literal(last_id)
                predicates.append(f"id > '{id_lit}'")
            order_clause = "ORDER BY id ASC"
        else:
            # Companion / custom ClickHouse table
            if custom_keyset_col:
                validate_sql_ident(custom_keyset_col, "keyset column")
                if last_id:
                    id_lit = escape_sql_literal(last_id)
                    predicates.append(f"`{custom_keyset_col}` > '{id_lit}'")
                order_clause = f"ORDER BY `{custom_keyset_col}` ASC"
            else:
                order_cols = [validate_sql_ident(c, "order column") for c in custom_order_cols]
                if not order_cols:
                    raise ValueError(
                        f"Deterministic ORDER BY columns required for custom table {table!r} without 'id'"
                    )
                order_terms = [f"`{c}` ASC NULLS LAST" for c in order_cols]
                order_terms.extend(
                    _render_tiebreak_order_term(name, ch_type)
                    for name, ch_type in custom_tiebreak_cols
                )
                order_clause = "ORDER BY " + ", ".join(order_terms)
                cursor_vals, tie_skip = _parse_custom_order_cursor(last_id, len(order_cols))
                if cursor_vals is not None:
                    predicates.append(
                        _build_keyset_ge_predicate(
                            order_cols, cursor_vals, col_types=custom_order_col_types
                        )
                    )
                    if tie_skip > 0:
                        offset_clause = f"OFFSET {int(tie_skip)}"
                elif batch_offset > 0:
                    offset_clause = f"OFFSET {int(batch_offset)}"

        where_clause = f"WHERE {' AND '.join(predicates)}" if predicates else ""
        parts = [f"SELECT * FROM `{table}` FINAL"]
        if where_clause:
            parts.append(where_clause)
        if order_clause:
            parts.append(order_clause)
        parts.append(f"LIMIT {int(batch_size)}")
        if offset_clause:
            parts.append(offset_clause)
        sql = " ".join(parts)
        return self.query_json_each_row(sql)


# ClickHouse column kinds that `SELECT *` does not return (so a cursor cannot read them from rows).
_CH_NON_SELECT_STAR_KINDS = frozenset({"MATERIALIZED", "ALIAS", "EPHEMERAL"})
# Tiebreak column types ordered by their deterministic text form (`toString`) instead of their
# value: types ClickHouse cannot (or, depending on version, may not) compare in ORDER BY, and
# floats, whose ORDER BY equality is coarser than their output (-0.0 sorts equal to 0.0). A false
# positive here only costs sort speed, never order.
_CH_TEXT_ORDER_TYPE_RE = re.compile(
    r"AggregateFunction\(|Map\(|Object\(|JSON|Dynamic|Variant\(|Nothing|Float"
)
# Plain identifiers, plus dotted `Nested` sub-columns (`n.key`), which are safe inside backticks.
_CH_TIEBREAK_COL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
# Scalar DateTime / DateTime64 columns (including Nullable / LowCardinality wrappers).
_CH_DATETIME_TYPE_RE = re.compile(
    r"^(?:(?:Nullable|LowCardinality)\s*\(\s*)*DateTime(?:64)?\b"
)
# Scalar integer columns (including Nullable / LowCardinality wrappers).
_CH_INT_TYPE_RE = re.compile(
    r"^(?:(?:Nullable|LowCardinality)\s*\(\s*)*U?Int(?:8|16|32|64|128|256)\b"
)


def _render_tiebreak_order_term(name: str, ch_type: str) -> str:
    """Render one ORDER BY tiebreak term; raise ValueError for a name that is unsafe to quote."""
    if not _CH_TIEBREAK_COL_RE.match(name):
        raise ValueError(f"invalid tiebreak column identifier: {name!r}")
    quoted = f"`{name}`"
    if _CH_TEXT_ORDER_TYPE_RE.search(ch_type or ""):
        return f"toString({quoted}) ASC NULLS LAST"
    return f"{quoted} ASC NULLS LAST"


def custom_tiebreak_columns(
    col_info: Sequence[Tuple[str, str, str]],
    key_cols: Sequence[str],
) -> List[Tuple[str, str]]:
    """Columns appended to ORDER BY after the keyset columns of a custom table without `id`.

    ClickHouse returns rows that are equal on every ORDER BY expression in an arbitrary order
    that can differ between queries. The keyset cursor (`>=` plus `OFFSET tie_skip`) is exact only
    when the page order is total, so every column that `SELECT *` returns and that is not already
    a keyset column becomes a tiebreak. Rows that still tie are equal in every returned column, so
    any order among them yields the same migrated rows. Raises ValueError (before any batch is
    sent) if a column name cannot be quoted safely, rather than paging with a partial order.
    """
    keys = set(key_cols)
    out: List[Tuple[str, str]] = []
    for name, ch_type, default_kind in col_info:
        if default_kind in _CH_NON_SELECT_STAR_KINDS or name in keys:
            continue
        _render_tiebreak_order_term(name, ch_type)
        out.append((name, ch_type))
    return out


def _sql_literal_for_keyset(val: Any, col_type: str = "") -> str:
    """Format a non-NULL Python cursor value as a safe ClickHouse SQL literal."""
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return f"'{escape_sql_literal(str(val))}'"
        return repr(val)
    if (
        isinstance(val, str)
        and col_type
        and _CH_DATETIME_TYPE_RE.match(col_type.strip())
    ):
        if (
            val.strip()
            and not _has_explicit_tz_offset(val)
            and parse_timestamp_to_signed_ns(val) is not None
        ):
            raise ValueError(
                f"Refusing offset-less DateTime/DateTime64 cursor value {val!r} for type "
                f"{col_type!r}: cursors must carry an explicit UTC/timezone offset (e.g. 'Z'). "
                "Restart without --resume or with a fresh checkpoint DB."
            )
        ts_expr = _format_ch_utc_datetime64_expr(val)
        if ts_expr is not None:
            return ts_expr
    return f"'{escape_sql_literal(str(val))}'"


def _build_keyset_ge_predicate(
    order_cols: Sequence[str],
    cursor_vals: Sequence[Any],
    col_types: Optional[Mapping[str, str]] = None,
) -> str:
    """Build a NULL-safe lexicographic `>=` predicate matching `ORDER BY c1 ASC NULLS LAST, ...`."""
    if not order_cols or len(order_cols) != len(cursor_vals):
        raise ValueError("order_cols and cursor_vals must be non-empty and have equal length")

    types_map = col_types or {}

    def eq_expr(col: str, val: Any) -> str:
        if val is None:
            return f"`{col}` IS NULL"
        return f"`{col}` = {_sql_literal_for_keyset(val, types_map.get(col, ''))}"

    branches: List[str] = []
    n = len(order_cols)
    for i in range(n):
        col = order_cols[i]
        val = cursor_vals[i]
        col_ty = types_map.get(col, "")
        prefix = [eq_expr(order_cols[j], cursor_vals[j]) for j in range(i)]
        if i == n - 1:
            if val is None:
                leaf = f"`{col}` IS NULL"
            else:
                leaf = f"(`{col}` >= {_sql_literal_for_keyset(val, col_ty)} OR `{col}` IS NULL)"
            terms = prefix + [leaf]
            branches.append("(" + " AND ".join(terms) + ")" if len(terms) > 1 else leaf)
        else:
            if val is None:
                continue
            leaf = f"(`{col}` > {_sql_literal_for_keyset(val, col_ty)} OR `{col}` IS NULL)"
            terms = prefix + [leaf]
            branches.append("(" + " AND ".join(terms) + ")" if len(terms) > 1 else leaf)

    if len(branches) == 1:
        return branches[0]
    return "(" + " OR ".join(branches) + ")"


def _parse_custom_order_cursor(last_id: str, num_cols: int) -> Tuple[Optional[List[Any]], int]:
    """Parse a tie-preserving custom-table cursor `{"k": [...], "s": tie_skip}`."""
    if not last_id:
        return (None, 0)
    try:
        parsed = json.loads(last_id)
    except Exception:
        return (None, 0)
    if (
        isinstance(parsed, dict)
        and isinstance(parsed.get("k"), list)
        and len(parsed["k"]) == num_cols
    ):
        return (parsed["k"], max(0, to_int(parsed.get("s"), 0)))
    return (None, 0)


def _extract_custom_key(row: Dict[str, Any], order_cols: Sequence[str]) -> List[Any]:
    return [row.get(c) for c in order_cols]


def _encode_custom_order_cursor(
    raw_rows: Sequence[Dict[str, Any]],
    order_cols: Sequence[str],
    prev_cursor_id: str = "",
) -> str:
    """Compute the tie-preserving cursor `{"k": last_key, "s": tie_skip}` for the next batch."""
    last_key = _extract_custom_key(raw_rows[-1], order_cols)
    last_key_json = json.dumps(last_key, separators=(",", ":"))
    trailing_ties = 0
    for row in reversed(raw_rows):
        if json.dumps(_extract_custom_key(row, order_cols), separators=(",", ":")) == last_key_json:
            trailing_ties += 1
        else:
            break
    prev_key, prev_tie_skip = _parse_custom_order_cursor(prev_cursor_id, len(order_cols))
    if prev_key is not None and json.dumps(prev_key, separators=(",", ":")) == last_key_json:
        tie_skip = prev_tie_skip + trailing_ties
    else:
        tie_skip = trailing_ties
    return json.dumps({"k": last_key, "s": tie_skip}, separators=(",", ":"))


class TrajectDbClient:
    """HTTP client for TrajectDB ingestion & SQL verification queries with retry & Idempotency-Key."""

    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        timeout_secs: float = 30.0,
        max_retries: int = 5,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_secs = max(1.0, float(timeout_secs))
        self.max_retries = max(1, int(max_retries))

    def _post_json(
        self,
        path: str,
        payload_bytes: bytes,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries):
            req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as e:
                err_body = sanitize_error_body(e.read().decode("utf-8", errors="replace"))
                last_err = RuntimeError(f"TrajectDB POST {path} HTTP {e.code}: {err_body}")
                if e.code in (409, 429, 500, 502, 503, 504) and attempt + 1 < self.max_retries:
                    delay = min(10.0, 0.2 * (2 ** attempt))
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    if retry_after:
                        try:
                            delay = max(delay, min(30.0, float(retry_after)))
                        except ValueError:
                            pass
                    time.sleep(delay)
                    continue
                raise last_err from e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = e
                if attempt + 1 < self.max_retries:
                    time.sleep(min(10.0, 0.2 * (2 ** attempt)))
                    continue
                raise RuntimeError(f"TrajectDB POST {path} failed: {e}") from e
        raise RuntimeError(f"TrajectDB POST {path} exhausted retries: {last_err}")

    def ingest_spans_batch(
        self, spans: List[Dict[str, Any]], idempotency_key: str
    ) -> Tuple[Dict[str, Any], str]:
        body = json.dumps(spans, separators=(",", ":"), sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(body).hexdigest()
        resp = self._post_json(
            "/api/v1/spans/batch?dedup_span_id=1",
            body,
            idempotency_key=idempotency_key,
        )
        return resp, digest

    def post_annotation(self, annotation: Dict[str, Any], idempotency_key: str) -> Dict[str, Any]:
        body = json.dumps(annotation, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self._post_json("/api/v1/annotations", body, idempotency_key=idempotency_key)

    def put_scores_batch(self, scores: List[Dict[str, Any]], idempotency_key: str) -> Dict[str, Any]:
        body = json.dumps(scores, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self._post_json("/api/v1/scores", body, idempotency_key=idempotency_key)

    def insert_custom_rows_jsoneachrow(
        self,
        table: str,
        rows: Sequence[Dict[str, Any]],
        idempotency_key: str,
    ) -> Tuple[str, str]:
        """Insert companion/custom table rows via ClickHouse `INSERT INTO <table> FORMAT JSONEachRow`."""
        payload_text = format_jsoneachrow_insert(table, rows)
        payload_bytes = payload_text.encode("utf-8")
        digest = hashlib.sha256(payload_bytes).hexdigest()
        url = f"{self.base_url}/"
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Accept": "application/json, text/plain",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
            headers["X-ClickHouse-Key"] = self.api_key
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key

        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries):
            req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_secs) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                return raw, digest
            except urllib.error.HTTPError as e:
                err_body = sanitize_error_body(e.read().decode("utf-8", errors="replace"))
                last_err = RuntimeError(
                    f"TrajectDB INSERT INTO {table} FORMAT JSONEachRow HTTP {e.code}: {err_body}"
                )
                if e.code in (409, 429, 500, 502, 503, 504) and attempt + 1 < self.max_retries:
                    delay = min(10.0, 0.2 * (2 ** attempt))
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    if retry_after:
                        try:
                            delay = max(delay, min(30.0, float(retry_after)))
                        except ValueError:
                            pass
                    time.sleep(delay)
                    continue
                raise last_err from e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = e
                if attempt + 1 < self.max_retries:
                    time.sleep(min(10.0, 0.2 * (2 ** attempt)))
                    continue
                raise RuntimeError(f"TrajectDB INSERT INTO {table} failed: {e}") from e
        raise RuntimeError(f"TrajectDB INSERT INTO {table} exhausted retries: {last_err}")

    def query_sql(self, sql: str) -> List[Dict[str, Any]]:
        body = json.dumps({"query": sql}, separators=(",", ":")).encode("utf-8")
        resp = self._post_json("/api/v1/query", body)
        rows = resp.get("rows")
        if isinstance(rows, list):
            return rows
        return []


def _extract_row_cursor(
    row: Dict[str, Any],
    kind: str,
    custom_keyset_col: str = "",
    custom_order_cols: Sequence[str] = (),
    raw_rows: Optional[Sequence[Dict[str, Any]]] = None,
    prev_cursor_id: str = "",
) -> Tuple[str, str]:
    if kind == "custom":
        if custom_keyset_col:
            row_id = str(row.get(custom_keyset_col) or "")
            return ("", row_id)
        if custom_order_cols:
            rows_for_cursor = raw_rows if raw_rows else [row]
            return ("", _encode_custom_order_cursor(rows_for_cursor, custom_order_cols, prev_cursor_id))
        return ("", "")
    row_id = str(row.get("id") or row.get("span_id") or row.get("score_id") or "")
    if kind == "spans":
        raw_ts = row.get("start_time")
        if raw_ts is None:
            raw_ts = row.get("start_ns")
        row_ts = str(raw_ts) if raw_ts is not None else ""
        return (row_ts, row_id)
    return ("", row_id)


def _validate_resumed_datetime_cursor(
    *,
    table: str,
    partition_key: str,
    kind: str,
    cursor_ts: str,
    cursor_id: str,
    span_start_time_type: str = "",
    custom_order_cols: Sequence[str] = (),
    custom_order_col_types: Optional[Mapping[str, str]] = None,
) -> None:
    """Fail closed if `--resume` loads an offset-less DateTime/DateTime64 cursor from a legacy journal."""
    if kind == "spans" and cursor_ts and cursor_ts.strip():
        ts_type = span_start_time_type.strip()
        is_dt = (
            bool(_CH_DATETIME_TYPE_RE.match(ts_type))
            if ts_type
            else bool(
                not INT_STR_RE.match(cursor_ts.strip())
                and not DEC_STR_RE.match(cursor_ts.strip())
                and parse_timestamp_to_signed_ns(cursor_ts) is not None
            )
        )
        if is_dt and not _has_explicit_tz_offset(cursor_ts):
            raise ValueError(
                f"Cannot safely --resume table {table!r} partition {partition_key!r}: stored "
                f"start_time cursor {cursor_ts!r} has no explicit UTC/timezone offset (written by "
                "a pre-UTC migrator). Restart without --resume or use a fresh checkpoint DB to "
                "avoid skipping or duplicating rows."
            )
        return

    if kind == "custom" and custom_order_cols and cursor_id:
        cursor_vals, _ = _parse_custom_order_cursor(cursor_id, len(custom_order_cols))
        if cursor_vals is None:
            return
        types_map = custom_order_col_types or {}
        for col, val in zip(custom_order_cols, cursor_vals):
            col_type = types_map.get(col, "")
            if (
                isinstance(val, str)
                and val.strip()
                and col_type
                and _CH_DATETIME_TYPE_RE.match(col_type.strip())
                and not _has_explicit_tz_offset(val)
            ):
                raise ValueError(
                    f"Cannot safely --resume table {table!r} partition {partition_key!r}: stored "
                    f"DateTime/DateTime64 cursor for column {col!r} ({val!r}) has no explicit "
                    "UTC/timezone offset (written by a pre-UTC migrator). Restart without "
                    "--resume or use a fresh checkpoint DB to avoid skipping or duplicating rows."
                )


def _validate_resumed_date_partition_journal(
    *,
    journal: CheckpointJournal,
    table: str,
    kind: str,
    partition_mode: str,
) -> None:
    """Fail closed if `--resume` runs in spans date-partition mode against a pre-UTC journal.

    Date-partition mode computes day keys via `toDate(start_time)`, which depends on
    `session_timezone` for zone-less `DateTime`/`DateTime64` and integer epoch columns. Resuming
    a legacy (pre-`session_timezone=UTC`) journal could skip UTC day keys that were previously
    marked completed under a server-local timezone.
    """
    if (
        kind == "spans"
        and partition_mode == "date"
        and not journal.is_utc_journal()
        and journal.has_table_progress(table)
    ):
        raise ValueError(
            f"Cannot safely --resume table {table!r} in date-partition mode: checkpoint DB was "
            "created without UTC session-timezone partition metadata (pre-UTC migrator), so "
            "`toDate(start_time)` day keys may not match UTC day boundaries. Restart without "
            "--resume or use a fresh checkpoint DB to avoid skipping or duplicating rows."
        )


DELETED_LOOKUP_CHUNK_SIZE = 500


def _fetch_live_zero_trace_score_ids(tdb: TrajectDbClient) -> Set[str]:
    """Fetch score_ids currently live under the all-zero trace_id (indexed by trace_id)."""
    live_ids: Set[str] = set()
    last_id = ""
    page_size = 1000
    while True:
        if last_id:
            last_lit = escape_tdb_sql_literal(last_id)
            sql = (
                f"SELECT score_id FROM scores "
                f"WHERE trace_id = '{ZERO_TRACE_ID}' AND score_id > '{last_lit}' "
                f"ORDER BY score_id ASC LIMIT {page_size}"
            )
        else:
            sql = (
                f"SELECT score_id FROM scores "
                f"WHERE trace_id = '{ZERO_TRACE_ID}' "
                f"ORDER BY score_id ASC LIMIT {page_size}"
            )
        rows = tdb.query_sql(sql)
        if not rows:
            break
        page_ids: List[str] = []
        for rf in rows:
            sid = rf.get("score_id")
            if sid is not None and str(sid) != "":
                s = str(sid)
                live_ids.add(s)
                page_ids.append(s)
        if len(rows) < page_size or not page_ids:
            break
        next_last = max(page_ids)
        if next_last <= last_id:
            break
        last_id = next_last
    return live_ids


def _resolve_deleted_no_trace_ids_for_table(
    tdb: TrajectDbClient,
    journal: CheckpointJournal,
    table: str,
    chunk_size: Optional[int] = None,
) -> None:
    """Resolve queued deleted no-trace score_ids once per table in resumable chunks."""
    unresolved = journal.get_unresolved_deleted_no_trace_ids(table)
    if not unresolved:
        return

    empty_count = sum(1 for sid in unresolved if not sid)
    if empty_count > 0:
        journal.mark_deleted_no_trace_chunk_resolved(table, [""], set())

    unique_ids = sorted({sid for sid in unresolved if sid})
    live_sample: List[str] = []
    deleted_sample: List[str] = []
    total_live = 0
    total_deleted = empty_count

    step = max(1, int(DELETED_LOOKUP_CHUNK_SIZE if chunk_size is None else chunk_size))
    for start in range(0, len(unique_ids), step):
        chunk = unique_ids[start : start + step]
        in_list = ", ".join(f"'{escape_tdb_sql_literal(sid)}'" for sid in chunk)
        found_rows = tdb.query_sql(
            f"SELECT score_id FROM scores WHERE score_id IN ({in_list})"
        )
        chunk_live: Set[str] = set()
        for rf in found_rows:
            found_id = rf.get("score_id")
            if found_id is not None and str(found_id) != "":
                chunk_live.add(str(found_id))
        c_live, c_del = journal.mark_deleted_no_trace_chunk_resolved(table, chunk, chunk_live)
        total_live += c_live
        total_deleted += c_del
        for sid in chunk:
            if sid in chunk_live:
                if len(live_sample) < 20:
                    live_sample.append(sid)
            else:
                if len(deleted_sample) < 20:
                    deleted_sample.append(sid)

    if total_live > 0:
        LOG.warning(
            "Table '%s': %d deleted score/annotation row(s) without trace_id or session_id "
            "are still live in target and counted in left_out_live (first %d ID(s): %s)",
            table,
            total_live,
            len(live_sample),
            ", ".join(live_sample),
        )
    if total_deleted > 0:
        LOG.info(
            "Table '%s': %d deleted score/annotation row(s) without trace_id or session_id "
            "are not live in target and counted in left_out_deleted (first %d ID(s): %s)",
            table,
            total_deleted,
            len(deleted_sample),
            ", ".join(deleted_sample),
        )


def migrate_partition(
    ch: ClickHouseClient,
    tdb: TrajectDbClient,
    journal: CheckpointJournal,
    table: str,
    partition_mode: str,
    partition_key: str,
    total_rows: int,
    batch_size: int,
    resume: bool,
    effective_cutoff_ts: str = "",
    cutoff_ts_col: str = "",
    custom_keyset_col: str = "",
    custom_order_cols: Sequence[str] = (),
    custom_tiebreak_cols: Sequence[Tuple[str, str]] = (),
    custom_order_col_types: Optional[Mapping[str, str]] = None,
    span_start_time_type: str = "",
    existing_zero_trace_ids: Optional[Set[str]] = None,
) -> Dict[str, int]:
    kind = table_kind(table)
    stats = {
        "rows_migrated": 0,
        "rows_skipped": 0,
        "batches_completed": 0,
        "batches_skipped": 0,
    }
    if resume:
        _validate_resumed_date_partition_journal(
            journal=journal,
            table=table,
            kind=kind,
            partition_mode=partition_mode,
        )
    if resume and journal.is_partition_completed(table, partition_key):
        LOG.info("Skipping completed partition %s/%s (%d rows)", table, partition_key, total_rows)
        stats["rows_skipped"] = total_rows
        stats["batches_skipped"] = max(1, (total_rows + batch_size - 1) // batch_size)
        return stats

    partition_has_unfinished_legacy = (
        resume
        and kind in ("scores", "annotations")
        and journal.has_or_mark_unfinished_legacy_partition(table, partition_key)
    )
    journal.upsert_partition(table, partition_key, total_rows, "in_progress")
    batch_offset = 0
    cursor_ts = ""
    cursor_id = ""
    resumed_from_journal = False
    while True:
        if resume:
            existing = journal.get_batch(table, partition_key, batch_offset)
            if existing and existing[0] == "completed":
                prev_rows = existing[1]
                prev_ts = existing[3]
                prev_id = existing[4]
                stats["batches_skipped"] += 1
                stats["rows_skipped"] += prev_rows
                LOG.debug(
                    "Skipping completed batch %s/%s offset=%d (%d rows, cursor=(%s, %s))",
                    table,
                    partition_key,
                    batch_offset,
                    prev_rows,
                    prev_ts,
                    prev_id,
                )
                cursor_ts = prev_ts
                cursor_id = prev_id
                resumed_from_journal = True
                batch_offset += prev_rows
                # Never break early on `prev_rows < batch_size`: `--batch-size` may have increased
                # across resumes! Always probe the next offset/cursor and let an empty fetch end cleanly.
                if prev_rows <= 0:
                    break
                continue

        if resumed_from_journal:
            _validate_resumed_datetime_cursor(
                table=table,
                partition_key=partition_key,
                kind=kind,
                cursor_ts=cursor_ts,
                cursor_id=cursor_id,
                span_start_time_type=span_start_time_type,
                custom_order_cols=custom_order_cols,
                custom_order_col_types=custom_order_col_types,
            )
            resumed_from_journal = False

        raw_rows = ch.fetch_batch_keyset(
            table=table,
            partition_mode=partition_mode,
            partition_key=partition_key,
            batch_size=batch_size,
            last_ts=cursor_ts,
            last_id=cursor_id,
            batch_offset=batch_offset,
            effective_cutoff_ts=effective_cutoff_ts,
            cutoff_ts_col=cutoff_ts_col,
            custom_keyset_col=custom_keyset_col,
            custom_order_cols=custom_order_cols,
            custom_tiebreak_cols=custom_tiebreak_cols,
            custom_order_col_types=custom_order_col_types,
            span_start_time_type=span_start_time_type,
        )
        if not raw_rows:
            break

        next_ts, next_id = _extract_row_cursor(
            raw_rows[-1],
            kind,
            custom_keyset_col,
            custom_order_cols,
            raw_rows=raw_rows,
            prev_cursor_id=cursor_id,
        )

        sent_rows = len(raw_rows)
        if kind == "spans":
            mapped = [map_clickhouse_span(r) for r in raw_rows]
            canonical = json.dumps(mapped, separators=(",", ":"), sort_keys=True).encode("utf-8")
            sha_hex = hashlib.sha256(canonical).hexdigest()
            idem_key = f"chmig:{table}:{partition_key}:{batch_offset}:{sha_hex[:24]}"
            journal.record_batch(
                table,
                partition_key,
                batch_offset,
                0,
                "in_progress",
                sha_hex,
                idem_key,
                last_ts=next_ts,
                last_id=next_id,
            )
            try:
                tdb.ingest_spans_batch(mapped, idempotency_key=idem_key)
            except Exception as exc:
                journal.record_batch(
                    table,
                    partition_key,
                    batch_offset,
                    0,
                    "failed",
                    sha_hex,
                    idem_key,
                    last_ts=cursor_ts,
                    last_id=cursor_id,
                    error_message=str(exc),
                )
                raise
            journal.record_batch(
                table,
                partition_key,
                batch_offset,
                len(mapped),
                "completed",
                sha_hex,
                idem_key,
                last_ts=next_ts,
                last_id=next_id,
            )
            sent_rows = len(mapped)
        elif kind in ("scores", "annotations"):
            has_human = False
            score_batch: List[Dict[str, Any]] = []
            zero_trace_ann: List[Tuple[int, Dict[str, Any]]] = []
            zero_trace_ann_ids: List[str] = []
            deleted_no_trace_ids: List[str] = []
            batch_left_out_live = 0
            left_out_live_ids: List[str] = []
            live_zero_ids = existing_zero_trace_ids or set()

            for idx, r in enumerate(raw_rows):
                is_human_row = _is_human_score_row(kind, r)
                if is_human_row:
                    has_human = True
                mapped = map_clickhouse_annotation(r) if is_human_row else map_clickhouse_score(r)
                is_deleted = bool(mapped.get("is_deleted")) or bool(
                    mapped.get("_peerdb_is_deleted")
                )
                row_id = str(
                    mapped.get("score_id")
                    or r.get("score_id")
                    or r.get("id")
                    or r.get("annotation_id")
                    or ""
                ).strip()
                if _has_trace_or_session(mapped):
                    if row_id and row_id in live_zero_ids:
                        batch_left_out_live += 1
                        if len(left_out_live_ids) < 20:
                            left_out_live_ids.append(row_id)
                        continue
                    score_batch.append(mapped)
                    continue

                if is_deleted:
                    deleted_no_trace_ids.append(row_id)
                elif is_human_row or (
                    str(mapped.get("source") or "").strip().lower()
                    in ("human", "annotator", "annotation")
                ):
                    has_human = True
                    ann_mapped = mapped if is_human_row else map_clickhouse_annotation(r)
                    ann_payload = _zero_trace_annotation_payload(ann_mapped)
                    if "label" not in ann_payload and "score" not in ann_payload:
                        batch_left_out_live += 1
                        if len(left_out_live_ids) < 20:
                            left_out_live_ids.append(row_id or f"<offset:{batch_offset + idx}>")
                    else:
                        zero_trace_ann.append((idx, ann_payload))
                        if len(zero_trace_ann_ids) < 20:
                            zero_trace_ann_ids.append(row_id or f"<offset:{batch_offset + idx}>")
                else:
                    batch_left_out_live += 1
                    if len(left_out_live_ids) < 20:
                        left_out_live_ids.append(row_id or f"<offset:{batch_offset + idx}>")

            if resume and has_human:
                prev_batch = journal.get_batch_idempotency_key(table, partition_key, batch_offset)
                unfinished_legacy_offset = (
                    prev_batch is not None
                    and prev_batch[0] != "completed"
                    and prev_batch[1].startswith("chmig:")
                )
                if unfinished_legacy_offset or partition_has_unfinished_legacy:
                    prev_key = prev_batch[1] if prev_batch is not None else "chmig:<earlier-offset>"
                    raise ValueError(
                        f"Cannot safely --resume unfinished legacy batch for table {table!r} "
                        f"partition {partition_key!r} offset={batch_offset}: batch contains human "
                        f"rows and prior checkpoint state ({prev_key!r}) was written by an "
                        "earlier migrator that stored human annotations under generated 'ann_' IDs. "
                        "Reload into an empty target, or delete the legacy 'ann_' rows and re-run "
                        "the scores and annotations tables with a new --checkpoint-db (rows with "
                        "an all-zero trace_id cannot be deleted via /api/v1/scores and require "
                        "reloading into an empty target)."
                    )

            if batch_left_out_live > 0:
                LOG.warning(
                    "Table '%s' partition '%s' offset=%d: left out %d live score/annotation "
                    "row(s) (missing trace/session, empty value, or conflicting live all-zero "
                    "trace rating; first %d ID(s): %s)",
                    table,
                    partition_key,
                    batch_offset,
                    batch_left_out_live,
                    len(left_out_live_ids),
                    ", ".join(left_out_live_ids),
                )
            if zero_trace_ann:
                LOG.warning(
                    "Table '%s' partition '%s' offset=%d: sending %d live human rating(s) "
                    "under all-zero trace_id (first %d ID(s): %s)",
                    table,
                    partition_key,
                    batch_offset,
                    len(zero_trace_ann),
                    len(zero_trace_ann_ids),
                    ", ".join(zero_trace_ann_ids),
                )

            canonical_payload: Any = (
                score_batch
                if not zero_trace_ann
                else {
                    "scores": score_batch,
                    "annotations": [a for _, a in zero_trace_ann],
                }
            )
            canonical = json.dumps(
                canonical_payload, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
            sha_hex = hashlib.sha256(canonical).hexdigest()
            batch_idem = f"chmig2:{table}:{partition_key}:{batch_offset}:{sha_hex[:24]}"
            journal.record_batch(
                table,
                partition_key,
                batch_offset,
                0,
                "in_progress",
                sha_hex,
                batch_idem,
                last_ts=next_ts,
                last_id=next_id,
            )
            try:
                if score_batch:
                    tdb.put_scores_batch(score_batch, idempotency_key=batch_idem)
                for idx, ann in zero_trace_ann:
                    tdb.post_annotation(ann, idempotency_key=f"{batch_idem}:a{idx}")
            except Exception as exc:
                journal.record_batch(
                    table,
                    partition_key,
                    batch_offset,
                    0,
                    "failed",
                    sha_hex,
                    batch_idem,
                    last_ts=cursor_ts,
                    last_id=cursor_id,
                    error_message=str(exc),
                )
                raise
            journal.record_batch(
                table,
                partition_key,
                batch_offset,
                len(raw_rows),
                "completed",
                sha_hex,
                batch_idem,
                last_ts=next_ts,
                last_id=next_id,
                left_out_live=batch_left_out_live,
                left_out_deleted=0,
                zero_trace_annotations=len(zero_trace_ann),
                deleted_no_trace_ids=deleted_no_trace_ids,
            )
            sent_rows = len(score_batch) + len(zero_trace_ann)
        elif kind == "custom":
            payload_text = format_jsoneachrow_insert(table, raw_rows)
            sha_hex = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
            batch_idem = f"chmig:{table}:{partition_key}:{batch_offset}:{sha_hex[:24]}"
            journal.record_batch(
                table,
                partition_key,
                batch_offset,
                0,
                "in_progress",
                sha_hex,
                batch_idem,
                last_ts=next_ts,
                last_id=next_id,
            )
            try:
                tdb.insert_custom_rows_jsoneachrow(
                    table=table, rows=raw_rows, idempotency_key=batch_idem
                )
            except Exception as exc:
                journal.record_batch(
                    table,
                    partition_key,
                    batch_offset,
                    0,
                    "failed",
                    sha_hex,
                    batch_idem,
                    last_ts=cursor_ts,
                    last_id=cursor_id,
                    error_message=str(exc),
                )
                raise
            journal.record_batch(
                table,
                partition_key,
                batch_offset,
                len(raw_rows),
                "completed",
                sha_hex,
                batch_idem,
                last_ts=next_ts,
                last_id=next_id,
            )
        else:
            raise ValueError(f"unsupported table: {table}")

        stats["rows_migrated"] += sent_rows
        stats["batches_completed"] += 1
        cursor_ts = next_ts
        cursor_id = next_id
        batch_offset += len(raw_rows)
        if len(raw_rows) < batch_size:
            break

    journal.upsert_partition(
        table,
        partition_key,
        max(total_rows, batch_offset),
        "completed",
        last_ts=cursor_ts,
        last_id=cursor_id,
    )
    return stats


def run_migration(
    ch: ClickHouseClient,
    tdb: TrajectDbClient,
    journal: CheckpointJournal,
    tables: Sequence[str],
    batch_size: int,
    workers: int,
    resume: bool,
    cutoff_ts: str = "",
    overlap_secs: int = 0,
    cutoff_ts_col: str = "",
) -> Dict[str, Any]:
    started = time.monotonic()
    effective_cutoff_ts = compute_effective_cutoff_ts(cutoff_ts, overlap_secs) if cutoff_ts else ""
    journal.bind_or_verify_scope(ch.database, effective_cutoff_ts, resume=resume)
    table_reports: Dict[str, Any] = {}
    total_rows_migrated = 0
    total_rows_skipped = 0
    total_batches_completed = 0
    total_batches_skipped = 0
    total_legacy_batches = 0
    total_left_out_live = 0
    total_left_out_deleted = 0
    total_zero_trace_annotations = 0

    for table in tables:
        validate_sql_ident(table, "table")
        kind = table_kind(table)
        custom_keyset_col = ""
        custom_order_cols: List[str] = []
        custom_tiebreak_cols: List[Tuple[str, str]] = []
        custom_order_col_types: Dict[str, str] = {}
        span_start_time_type = ""
        if kind == "spans":
            span_col_info = ch.get_table_column_types(table)
            for name, ch_type, _ in span_col_info:
                if name == "start_time":
                    span_start_time_type = ch_type
                    break
        elif kind == "custom":
            col_info = ch.get_table_column_types(table)
            cols = [name for name, _, _ in col_info]
            if "id" in cols:
                custom_keyset_col = "id"
            else:
                if not col_info:
                    # Without the column list no total page order can be built, and a partial
                    # order lets `OFFSET tie_skip` skip or resend tied rows silently.
                    raise RuntimeError(
                        f"Cannot deterministically paginate custom table {table!r}: "
                        "no 'id' column and system.columns is unavailable"
                    )
                # The cursor reads key values back from `SELECT *` rows, so only columns that
                # `SELECT *` returns (not MATERIALIZED / ALIAS / EPHEMERAL) can be keyset columns.
                selectable = [
                    name for name, _, dk in col_info if dk not in _CH_NON_SELECT_STAR_KINDS
                ]
                sk_cols = ch.get_table_sorting_key(table)
                if sk_cols:
                    custom_order_cols = [c for c in sk_cols if c in selectable]
                if not custom_order_cols:
                    custom_order_cols = [c for c in selectable if SQL_IDENT_RE.match(c)]
                if not custom_order_cols:
                    raise RuntimeError(
                        f"Cannot deterministically paginate custom table {table!r}: "
                        "no 'id' column and no usable sorting-key or identifier columns"
                    )
                custom_tiebreak_cols = custom_tiebreak_columns(col_info, custom_order_cols)
                order_col_set = set(custom_order_cols)
                custom_order_col_types = {
                    name: ch_type for name, ch_type, _ in col_info if name in order_col_set
                }
        partition_mode, partitions = ch.discover_partitions(
            table,
            effective_cutoff_ts=effective_cutoff_ts,
            cutoff_ts_col=cutoff_ts_col,
        )
        if resume:
            _validate_resumed_date_partition_journal(
                journal=journal,
                table=table,
                kind=kind,
                partition_mode=partition_mode,
            )
        LOG.info(
            "Table '%s' (kind=%s): discovered %d partition(s) via mode=%s%s",
            table,
            kind,
            len(partitions),
            partition_mode,
            f" cutoff<={effective_cutoff_ts}" if effective_cutoff_ts else "",
        )
        t_rows_mig = 0
        t_rows_skip = 0
        t_batches_done = 0
        t_batches_skip = 0

        existing_zero_trace_ids: Set[str] = set()
        if kind in ("scores", "annotations") and any(
            not (resume and journal.is_partition_completed(table, pk))
            for pk, _ in partitions
        ):
            existing_zero_trace_ids = _fetch_live_zero_trace_score_ids(tdb)

        max_w = max(1, min(workers, len(partitions) or 1))
        if max_w == 1 or len(partitions) <= 1:
            for pk, nrows in partitions:
                st = migrate_partition(
                    ch,
                    tdb,
                    journal,
                    table,
                    partition_mode,
                    pk,
                    nrows,
                    batch_size,
                    resume,
                    effective_cutoff_ts=effective_cutoff_ts,
                    cutoff_ts_col=cutoff_ts_col,
                    custom_keyset_col=custom_keyset_col,
                    custom_order_cols=custom_order_cols,
                    custom_tiebreak_cols=custom_tiebreak_cols,
                    custom_order_col_types=custom_order_col_types,
                    span_start_time_type=span_start_time_type,
                    existing_zero_trace_ids=existing_zero_trace_ids,
                )
                t_rows_mig += st["rows_migrated"]
                t_rows_skip += st["rows_skipped"]
                t_batches_done += st["batches_completed"]
                t_batches_skip += st["batches_skipped"]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
                futs = {
                    pool.submit(
                        migrate_partition,
                        ch,
                        tdb,
                        journal,
                        table,
                        partition_mode,
                        pk,
                        nrows,
                        batch_size,
                        resume,
                        effective_cutoff_ts,
                        cutoff_ts_col,
                        custom_keyset_col,
                        custom_order_cols,
                        custom_tiebreak_cols,
                        custom_order_col_types,
                        span_start_time_type,
                        existing_zero_trace_ids,
                    ): pk
                    for pk, nrows in partitions
                }
                for fut in concurrent.futures.as_completed(futs):
                    st = fut.result()
                    t_rows_mig += st["rows_migrated"]
                    t_rows_skip += st["rows_skipped"]
                    t_batches_done += st["batches_completed"]
                    t_batches_skip += st["batches_skipped"]

        if kind in ("scores", "annotations"):
            _resolve_deleted_no_trace_ids_for_table(tdb, journal, table)

        t_legacy_batches = (
            journal.count_legacy_completed_batches(table)
            if (resume and kind in ("scores", "annotations"))
            else 0
        )
        if t_legacy_batches > 0:
            LOG.warning(
                "Table '%s' has %d completed batch(es) written with legacy 'chmig:' checkpoint "
                "keys; human annotations in those batches may have been stored under generated "
                "'ann_' IDs and import timestamps. To replace them without resetting other tables, "
                "delete the legacy 'ann_' rows and re-run the scores and annotations tables with a "
                "new --checkpoint-db (rows with an all-zero trace_id or larger updated_at-derived "
                "versions require reloading into an empty target).",
                table,
                t_legacy_batches,
            )

        t_left_out_live, t_left_out_deleted = journal.left_out_counts(table)
        t_zero_trace_annotations = journal.zero_trace_annotation_count(table)
        table_reports[table] = {
            "kind": kind,
            "partition_mode": partition_mode,
            "partitions": len(partitions),
            "rows_migrated": t_rows_mig,
            "rows_skipped": t_rows_skip,
            "batches_completed": t_batches_done,
            "batches_skipped": t_batches_skip,
            "legacy_batches": t_legacy_batches,
            "left_out_live": t_left_out_live,
            "left_out_deleted": t_left_out_deleted,
            "zero_trace_annotations": t_zero_trace_annotations,
        }
        total_rows_migrated += t_rows_mig
        total_rows_skipped += t_rows_skip
        total_batches_completed += t_batches_done
        total_batches_skipped += t_batches_skip
        total_legacy_batches += t_legacy_batches
        total_left_out_live += t_left_out_live
        total_left_out_deleted += t_left_out_deleted
        total_zero_trace_annotations += t_zero_trace_annotations

    report: Dict[str, Any] = {
        "mode": "migrate",
        "status": "incomplete" if total_left_out_live > 0 else "ok",
        "resume": resume,
        "checkpoint_db": journal.db_path,
        "tables": table_reports,
        "rows_migrated": total_rows_migrated,
        "rows_skipped": total_rows_skipped,
        "batches_completed": total_batches_completed,
        "batches_skipped": total_batches_skipped,
        "legacy_batches": total_legacy_batches,
        "left_out_live": total_left_out_live,
        "left_out_deleted": total_left_out_deleted,
        "zero_trace_annotations": total_zero_trace_annotations,
        "checkpoint_summary": journal.summary(),
        "elapsed_secs": round(time.monotonic() - started, 4),
    }
    if cutoff_ts:
        report["cutoff_ts"] = cutoff_ts
        report["overlap_secs"] = max(0, int(overlap_secs))
        report["effective_cutoff_ts"] = effective_cutoff_ts
    return report


def floats_close(a: float, b: float, tol: float) -> bool:
    return abs(a - b) <= max(tol, tol * max(abs(a), abs(b)))


def _first_val(rows: List[Dict[str, Any]], *keys: str) -> Any:
    if not rows:
        return None
    row = rows[0]
    for k in keys:
        if k in row and row[k] is not None:
            return row[k]
    return next(iter(row.values()), None)


def run_shadow_diff(
    ch: ClickHouseClient,
    tdb: TrajectDbClient,
    tables: Sequence[str],
    sample_size: int = 20,
    float_tolerance: float = 1e-4,
    cutoff_ts: str = "",
    overlap_secs: int = 0,
    cutoff_ts_col: str = "",
) -> Dict[str, Any]:
    """Run paired `FINAL` verification queries against ClickHouse & TrajectDB and return parity JSON."""
    started = time.monotonic()
    effective_cutoff_ts = compute_effective_cutoff_ts(cutoff_ts, overlap_secs) if cutoff_ts else ""
    checks: Dict[str, Any] = {}
    diffs: List[Dict[str, Any]] = []

    span_source_tables = [t for t in tables if table_kind(t) == "spans"]
    if span_source_tables:
        span_tbl = validate_sql_ident(span_source_tables[0], "table")
        span_pred = cutoff_predicate_for_table(span_tbl, effective_cutoff_ts, cutoff_ts_col)
        span_where = f" WHERE {span_pred}" if span_pred else ""
        tdb_span_pred = tdb_cutoff_predicate_for_table("spans", effective_cutoff_ts)
        tdb_span_where = f" WHERE {tdb_span_pred}" if tdb_span_pred else ""
        tdb_span_and = f" AND {tdb_span_pred}" if tdb_span_pred else ""

        # 1. Total row count
        ch_total = to_int(
            _first_val(
                ch.query_json_each_row(
                    f"SELECT count() AS total_rows FROM `{span_tbl}` FINAL{span_where}"
                ),
                "total_rows",
                "count()",
            ),
            0,
        )
        tdb_total = to_int(
            _first_val(
                tdb.query_sql(f"SELECT COUNT(*) AS total_rows FROM spans{tdb_span_where}"),
                "total_rows",
                "COUNT(*)",
            ),
            0,
        )
        total_ok = ch_total == tdb_total
        checks["total_row_count"] = {
            "ok": total_ok,
            "table": span_tbl,
            "clickhouse": ch_total,
            "trajectdb": tdb_total,
        }
        if not total_ok:
            diffs.append(
                {
                    "check": "total_row_count",
                    "table": span_tbl,
                    "clickhouse": ch_total,
                    "trajectdb": tdb_total,
                    "delta": tdb_total - ch_total,
                }
            )

        # 2. Error count
        ch_errors = to_int(
            _first_val(
                ch.query_json_each_row(
                    f"SELECT countIf(upperUTF8(toString(status)) IN "
                    f"('ERROR', 'ERR', 'FAILED', 'STATUS_CODE_ERROR', '2')) AS error_count "
                    f"FROM `{span_tbl}` FINAL{span_where}"
                ),
                "error_count",
            ),
            0,
        )
        tdb_errors = to_int(
            _first_val(
                tdb.query_sql(f"SELECT COUNT(*) AS error_count FROM spans WHERE status = 'ERROR'{tdb_span_and}"),
                "error_count",
                "COUNT(*)",
            ),
            0,
        )
        err_ok = ch_errors == tdb_errors
        checks["error_count"] = {
            "ok": err_ok,
            "clickhouse": ch_errors,
            "trajectdb": tdb_errors,
        }
        if not err_ok:
            diffs.append(
                {
                    "check": "error_count",
                    "clickhouse": ch_errors,
                    "trajectdb": tdb_errors,
                    "delta": tdb_errors - ch_errors,
                }
            )

        # 3. Distinct trace count
        ch_traces = to_int(
            _first_val(
                ch.query_json_each_row(
                    f"SELECT uniqExact(trace_id) AS distinct_traces FROM `{span_tbl}` FINAL{span_where}"
                ),
                "distinct_traces",
            ),
            0,
        )
        tdb_traces = to_int(
            _first_val(
                tdb.query_sql(f"SELECT COUNT(DISTINCT trace_id) AS distinct_traces FROM spans{tdb_span_where}"),
                "distinct_traces",
                "COUNT(DISTINCT trace_id)",
            ),
            0,
        )
        traces_ok = ch_traces == tdb_traces
        checks["distinct_trace_count"] = {
            "ok": traces_ok,
            "clickhouse": ch_traces,
            "trajectdb": tdb_traces,
        }
        if not traces_ok:
            diffs.append(
                {
                    "check": "distinct_trace_count",
                    "clickhouse": ch_traces,
                    "trajectdb": tdb_traces,
                    "delta": tdb_traces - ch_traces,
                }
            )

        # 4. Per-model counts, cost, input_tokens, output_tokens
        ch_model_rows = ch.query_json_each_row(
            f"SELECT model, "
            f"count() AS cnt, "
            f"sum(cost) AS total_cost, "
            f"sum(prompt_tokens) AS total_input_tokens, "
            f"sum(completion_tokens) AS total_output_tokens "
            f"FROM `{span_tbl}` FINAL{span_where} GROUP BY model ORDER BY model ASC"
        )
        tdb_model_rows = tdb.query_sql(
            "SELECT model, "
            "COUNT(*) AS cnt, "
            "SUM(cost_usd) AS total_cost, "
            "SUM(input_tokens) AS total_input_tokens, "
            "SUM(output_tokens) AS total_output_tokens "
            f"FROM spans{tdb_span_where} GROUP BY model ORDER BY model ASC"
        )

        ch_by_model: Dict[str, Dict[str, Any]] = {}
        for r in ch_model_rows:
            m = str(r.get("model") or "")
            ch_by_model[m] = {
                "cnt": to_int(r.get("cnt"), 0),
                "total_cost": round(to_number(r.get("total_cost"), 0.0), 8),
                "total_input_tokens": to_int(r.get("total_input_tokens"), 0),
                "total_output_tokens": to_int(r.get("total_output_tokens"), 0),
            }
        tdb_by_model: Dict[str, Dict[str, Any]] = {}
        for r in tdb_model_rows:
            m = str(r.get("model") or "")
            tdb_by_model[m] = {
                "cnt": to_int(r.get("cnt"), 0),
                "total_cost": round(to_number(r.get("total_cost"), 0.0), 8),
                "total_input_tokens": to_int(r.get("total_input_tokens"), 0),
                "total_output_tokens": to_int(r.get("total_output_tokens"), 0),
            }

        all_models = sorted(set(ch_by_model.keys()) | set(tdb_by_model.keys()))
        model_ok = True
        for m in all_models:
            c_m = ch_by_model.get(m)
            t_m = tdb_by_model.get(m)
            if c_m is None or t_m is None:
                model_ok = False
                diffs.append(
                    {
                        "check": "per_model",
                        "model": m,
                        "clickhouse": c_m,
                        "trajectdb": t_m,
                    }
                )
                continue
            if (
                c_m["cnt"] != t_m["cnt"]
                or c_m["total_input_tokens"] != t_m["total_input_tokens"]
                or c_m["total_output_tokens"] != t_m["total_output_tokens"]
                or not floats_close(c_m["total_cost"], t_m["total_cost"], float_tolerance)
            ):
                model_ok = False
                diffs.append(
                    {
                        "check": "per_model",
                        "model": m,
                        "clickhouse": c_m,
                        "trajectdb": t_m,
                    }
                )
        checks["per_model"] = {
            "ok": model_ok,
            "models_compared": len(all_models),
            "clickhouse": ch_by_model,
            "trajectdb": tdb_by_model,
        }

        # 5. Sample point lookups by span_id (including exact epoch ns verification)
        ch_span_cols = set(ch.get_table_columns(span_tbl))
        if ch_span_cols:
            if "start_ns" in ch_span_cols:
                start_ns_expr = "start_ns AS start_ns"
            elif "start_time" in ch_span_cols:
                start_ns_expr = "toUnixTimestamp64Nano(toDateTime64(start_time, 9)) AS start_ns"
            elif "start_time_unix_nano" in ch_span_cols:
                start_ns_expr = "start_time_unix_nano AS start_ns"
            elif "timestamp" in ch_span_cols:
                start_ns_expr = "toUnixTimestamp64Nano(toDateTime64(timestamp, 9)) AS start_ns"
            else:
                start_ns_expr = ""

            if "end_ns" in ch_span_cols:
                end_ns_expr = "end_ns AS end_ns"
            elif "end_time" in ch_span_cols:
                end_ns_expr = "toUnixTimestamp64Nano(toDateTime64(end_time, 9)) AS end_ns"
            elif "end_time_unix_nano" in ch_span_cols:
                end_ns_expr = "end_time_unix_nano AS end_ns"
            else:
                end_ns_expr = ""
        else:
            start_ns_expr = "toUnixTimestamp64Nano(toDateTime64(start_time, 9)) AS start_ns"
            end_ns_expr = ""

        ch_sample_select = [
            "id",
            "trace_id",
            "model",
            "status",
            "cost",
            "prompt_tokens",
            "completion_tokens",
        ]
        if start_ns_expr:
            ch_sample_select.append(start_ns_expr)
        if end_ns_expr:
            ch_sample_select.append(end_ns_expr)

        ch_samples = ch.query_json_each_row(
            f"SELECT {', '.join(ch_sample_select)} "
            f"FROM `{span_tbl}` FINAL{span_where} ORDER BY start_time ASC, id ASC LIMIT {max(1, int(sample_size))}"
        )
        matched = 0
        missing = 0
        duplicates = 0
        mismatches = 0
        for srow in ch_samples:
            sid = canonical_hex_id(srow.get("span_id") or srow.get("id"), 16)
            tid = canonical_hex_id(srow.get("trace_id"), 32)
            sid_lit = escape_tdb_sql_literal(sid)
            found = tdb.query_sql(
                f"SELECT span_id, trace_id, model, status, cost_usd, input_tokens, output_tokens, "
                f"start_ns, end_ns "
                f"FROM spans WHERE span_id = '{sid_lit}'"
            )
            if len(found) == 0:
                missing += 1
                diffs.append({"check": "sample_point_lookup", "span_id": sid, "issue": "missing"})
                continue
            if len(found) > 1:
                duplicates += 1
                diffs.append(
                    {
                        "check": "sample_point_lookup",
                        "span_id": sid,
                        "issue": "duplicate",
                        "count": len(found),
                    }
                )
                continue
            tr = found[0]
            ch_status = normalize_status(srow.get("status"))
            tdb_status = normalize_status(tr.get("status"))
            ch_in = to_int(
                srow.get("input_tokens")
                if srow.get("input_tokens") is not None
                else srow.get("prompt_tokens"),
                0,
            )
            ch_out = to_int(
                srow.get("output_tokens")
                if srow.get("output_tokens") is not None
                else srow.get("completion_tokens"),
                0,
            )
            ch_cost = to_number(
                srow.get("cost_usd") if srow.get("cost_usd") is not None else srow.get("cost"),
                0.0,
            )
            ch_start_ns = parse_timestamp_to_ns(srow.get("start_ns"))
            tdb_start_ns = parse_timestamp_to_ns(tr.get("start_ns"))
            start_ns_mismatch = ch_start_ns is not None and tdb_start_ns != ch_start_ns

            ch_end_ns = parse_timestamp_to_ns(srow.get("end_ns"))
            if ch_end_ns is not None and ch_start_ns is not None and ch_end_ns < ch_start_ns:
                ch_end_ns = ch_start_ns
            tdb_end_ns = parse_timestamp_to_ns(tr.get("end_ns"))
            end_ns_mismatch = ch_end_ns is not None and tdb_end_ns != ch_end_ns

            tdb_tid = canonical_hex_id(tr.get("trace_id"), 32)
            if (
                tdb_tid != tid
                or str(tr.get("model") or "") != str(srow.get("model") or "")
                or tdb_status != ch_status
                or to_int(tr.get("input_tokens"), 0) != ch_in
                or to_int(tr.get("output_tokens"), 0) != ch_out
                or not floats_close(to_number(tr.get("cost_usd"), 0.0), ch_cost, float_tolerance)
                or start_ns_mismatch
                or end_ns_mismatch
            ):
                mismatches += 1
                ch_expected: Dict[str, Any] = {
                    "trace_id": tid,
                    "model": str(srow.get("model") or ""),
                    "status": ch_status,
                    "input_tokens": ch_in,
                    "output_tokens": ch_out,
                    "cost_usd": ch_cost,
                }
                if ch_start_ns is not None:
                    ch_expected["start_ns"] = ch_start_ns
                if ch_end_ns is not None:
                    ch_expected["end_ns"] = ch_end_ns
                diffs.append(
                    {
                        "check": "sample_point_lookup",
                        "span_id": sid,
                        "issue": "field_mismatch",
                        "clickhouse": ch_expected,
                        "trajectdb": tr,
                    }
                )
            else:
                matched += 1

        sample_ok = missing == 0 and duplicates == 0 and mismatches == 0
        checks["sample_point_lookups"] = {
            "ok": sample_ok,
            "sampled": len(ch_samples),
            "matched": matched,
            "missing": missing,
            "duplicates": duplicates,
            "mismatches": mismatches,
        }

    # 6. Scores / Annotations count parity (including FutureAGI eval tables!)
    eval_tables = [t for t in tables if table_kind(t) in ("scores", "annotations")]
    if eval_tables:
        ch_eval_total = 0
        for et in eval_tables:
            validate_sql_ident(et, "table")
            et_pred = cutoff_predicate_for_table(et, effective_cutoff_ts, cutoff_ts_col)
            et_where = f" WHERE {et_pred}" if et_pred else ""
            ch_eval_total += to_int(
                _first_val(
                    ch.query_json_each_row(
                        f"SELECT count() AS total_rows FROM `{et}` FINAL{et_where}"
                    ),
                    "total_rows",
                    "count()",
                ),
                0,
            )
        tdb_scores_pred = tdb_cutoff_predicate_for_table("scores", effective_cutoff_ts)
        tdb_scores_where = f" WHERE {tdb_scores_pred}" if tdb_scores_pred else ""
        tdb_eval_total = to_int(
            _first_val(
                tdb.query_sql(f"SELECT COUNT(*) AS total_rows FROM scores{tdb_scores_where}"),
                "total_rows",
                "COUNT(*)",
            ),
            0,
        )
        eval_ok = ch_eval_total == tdb_eval_total
        checks["scores_row_count"] = {
            "ok": eval_ok,
            "tables": eval_tables,
            "clickhouse": ch_eval_total,
            "trajectdb": tdb_eval_total,
        }
        if not eval_ok:
            diffs.append(
                {
                    "check": "scores_row_count",
                    "clickhouse": ch_eval_total,
                    "trajectdb": tdb_eval_total,
                    "delta": tdb_eval_total - ch_eval_total,
                }
            )

    # 7. Companion / custom tables count parity
    custom_tables = [t for t in tables if table_kind(t) == "custom"]
    for ct in custom_tables:
        validate_sql_ident(ct, "table")
        c_pred = cutoff_predicate_for_table(ct, effective_cutoff_ts, cutoff_ts_col)
        c_where = f"WHERE {c_pred}" if c_pred else ""
        ch_ct_total = to_int(
            _first_val(
                ch.query_json_each_row(
                    f"SELECT count() AS total_rows FROM `{ct}` FINAL {c_where}"
                ),
                "total_rows",
                "count()",
            ),
            0,
        )
        tdb_ct_pred = tdb_cutoff_predicate_for_table(ct, effective_cutoff_ts, cutoff_ts_col)
        tdb_ct_where = f" WHERE {tdb_ct_pred}" if tdb_ct_pred else ""
        tdb_ct_total = to_int(
            _first_val(
                tdb.query_sql(f"SELECT COUNT(*) AS total_rows FROM {ct}{tdb_ct_where}"),
                "total_rows",
                "COUNT(*)",
            ),
            0,
        )
        ct_ok = ch_ct_total == tdb_ct_total
        checks[f"custom_{ct}_row_count"] = {
            "ok": ct_ok,
            "table": ct,
            "clickhouse": ch_ct_total,
            "trajectdb": tdb_ct_total,
        }
        if not ct_ok:
            diffs.append(
                {
                    "check": f"custom_{ct}_row_count",
                    "table": ct,
                    "clickhouse": ch_ct_total,
                    "trajectdb": tdb_ct_total,
                    "delta": tdb_ct_total - ch_ct_total,
                }
            )

    parity_ok = len(diffs) == 0 and all(c.get("ok", False) for c in checks.values())
    out: Dict[str, Any] = {
        "mode": "shadow_diff",
        "parity_ok": parity_ok,
        "ch_url": redact_url(ch.base_url),
        "tdb_url": redact_url(tdb.base_url),
        "tables": list(tables),
        "checks": checks,
        "diffs": diffs,
        "elapsed_secs": round(time.monotonic() - started, 4),
    }
    if cutoff_ts:
        out["cutoff_ts"] = cutoff_ts
        out["overlap_secs"] = max(0, int(overlap_secs))
        out["effective_cutoff_ts"] = effective_cutoff_ts
    return out


def resolve_tables(args: argparse.Namespace) -> List[str]:
    """Merge `--tables` and repeatable `--table` flags into an ordered, deduplicated list."""
    selected: List[str] = []
    if getattr(args, "tables", None):
        for t in str(args.tables).split(","):
            name = t.strip().lower()
            if name and name not in selected:
                selected.append(name)
    for t in getattr(args, "table", None) or []:
        for part in str(t).split(","):
            name = part.strip().lower()
            if name and name not in selected:
                selected.append(name)
    if not selected:
        return ["spans", "scores"]
    return selected


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "TrajectDB v1.12.0 Resumable Checkpointed ClickHouse -> TrajectDB Migration "
            "& Shadow-Diff Engine (stdlib-only Python 3)"
        )
    )
    p.add_argument("--ch-url", required=True, help="ClickHouse HTTP URL (e.g. http://127.0.0.1:8123)")
    p.add_argument("--tdb-url", required=True, help="TrajectDB HTTP URL (e.g. http://127.0.0.1:4318)")
    p.add_argument("--ch-database", default="default", help="ClickHouse database name (default: default)")
    p.add_argument("--ch-user", default=os.environ.get("CLICKHOUSE_USER", ""), help="ClickHouse username")
    p.add_argument(
        "--ch-password",
        default=None,
        help="ClickHouse password (DEPRECATED on CLI argv; prefer --ch-password-file or CLICKHOUSE_PASSWORD env)",
    )
    p.add_argument(
        "--ch-password-file",
        default="",
        help="Path to mode-0600 file containing ClickHouse password (preferred over --ch-password)",
    )
    p.add_argument(
        "--tdb-api-key",
        default=None,
        help="TrajectDB API key (DEPRECATED on CLI argv; prefer --tdb-api-key-file or TRAJECTDB_API_KEY env)",
    )
    p.add_argument(
        "--tdb-api-key-file",
        default="",
        help="Path to mode-0600 file containing TrajectDB API key (preferred over --tdb-api-key)",
    )
    p.add_argument(
        "--checkpoint-db",
        default="./trajectdb_migration_checkpoint.sqlite",
        help="SQLite WAL checkpoint journal path",
    )
    p.add_argument(
        "--tables",
        default=None,
        help=(
            "Comma-separated ClickHouse tables to migrate/verify (default: spans,scores when "
            "neither --tables nor --table is given; supports core tables AND any companion custom "
            "table via INSERT INTO <table> FORMAT JSONEachRow)"
        ),
    )
    p.add_argument(
        "--table",
        action="append",
        default=[],
        help=(
            "Specific ClickHouse table to migrate/verify (repeatable; e.g. --table end_users "
            "--table trace_sessions --table end_user_id_remap --table model_hub_cell)"
        ),
    )
    p.add_argument(
        "--cutoff-ts",
        default="",
        help=(
            "Upper UTC ISO-8601 watermark timestamp for consistent dual-write cutover backfill "
            "(e.g. 2026-04-01T00:00:00Z)"
        ),
    )
    p.add_argument(
        "--overlap-secs",
        type=int,
        default=0,
        help=(
            "Safety overlap window in seconds added to --cutoff-ts so late-arriving dual-write "
            "records are captured without gaps (default: 0)"
        ),
    )
    p.add_argument(
        "--cutoff-ts-col",
        default="",
        help="Optional ClickHouse timestamp column override for --cutoff-ts filtering",
    )
    p.add_argument(
        "--batch-size",
        type=int,
        default=2000,
        help="Rows per ClickHouse/TrajectDB batch (1..=10000, default: 2000)",
    )
    p.add_argument("--workers", type=int, default=4, help="Parallel partition workers (default: 4)")
    p.add_argument(
        "--resume",
        action="store_true",
        help="Resume from --checkpoint-db skipping already completed partitions/batches",
    )
    p.add_argument(
        "--shadow-diff",
        action="store_true",
        help="Run paired ClickHouse vs TrajectDB parity verification and output JSON report",
    )
    p.add_argument(
        "--max-bytes-per-query",
        type=int,
        default=DEFAULT_MAX_BYTES_PER_QUERY,
        help=f"ClickHouse SETTINGS max_bytes_to_read safety cap (default: {DEFAULT_MAX_BYTES_PER_QUERY})",
    )
    p.add_argument(
        "--max-execution-time",
        type=int,
        default=DEFAULT_MAX_EXECUTION_TIME,
        help=f"ClickHouse SETTINGS max_execution_time safety cap in seconds (default: {DEFAULT_MAX_EXECUTION_TIME})",
    )
    p.add_argument("--max-retries", type=int, default=5, help="Max HTTP retry attempts (default: 5)")
    p.add_argument("--timeout-secs", type=float, default=30.0, help="HTTP request timeout in seconds")
    p.add_argument(
        "--sample-size",
        type=int,
        default=20,
        help="Number of sample span point lookups during --shadow-diff (default: 20)",
    )
    p.add_argument(
        "--float-tolerance",
        type=float,
        default=1e-4,
        help="Relative/absolute float tolerance for cost comparison in --shadow-diff",
    )
    p.add_argument("--output-json", default="", help="Optional path to also write JSON report")
    p.add_argument("--verbose", action="store_true", help="Enable verbose debug logging on stderr")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        stream=sys.stderr,
    )

    tables = resolve_tables(args)
    if not tables:
        LOG.error("--tables / --table must specify at least one table")
        return 1
    for t in tables:
        try:
            validate_sql_ident(t, "table")
        except ValueError as exc:
            LOG.error("%s", exc)
            return 1
    if args.cutoff_ts:
        try:
            compute_effective_cutoff_ts(args.cutoff_ts, args.overlap_secs)
        except ValueError as exc:
            LOG.error("Invalid --cutoff-ts %r: %s", args.cutoff_ts, exc)
            return 1

    batch_size = max(1, min(10_000, int(args.batch_size)))
    workers = max(1, min(64, int(args.workers)))

    if args.ch_password_file:
        ch_password = load_secret_from_file(args.ch_password_file, "ClickHouse password")
    elif args.ch_password is not None:
        if args.ch_password:
            LOG.warning(
                "Passing --ch-password via CLI argv exposes credentials in process listings; "
                "prefer --ch-password-file (mode 0600) or CLICKHOUSE_PASSWORD env var"
            )
        ch_password = args.ch_password
    else:
        ch_password = os.environ.get("CLICKHOUSE_PASSWORD", "")

    if args.tdb_api_key_file:
        tdb_api_key = load_secret_from_file(args.tdb_api_key_file, "TrajectDB API key")
    elif args.tdb_api_key is not None:
        if args.tdb_api_key:
            LOG.warning(
                "Passing --tdb-api-key via CLI argv exposes credentials in process listings; "
                "prefer --tdb-api-key-file (mode 0600) or TRAJECTDB_API_KEY env var"
            )
        tdb_api_key = args.tdb_api_key
    else:
        tdb_api_key = os.environ.get("TRAJECTDB_API_KEY", "")

    ch = ClickHouseClient(
        base_url=args.ch_url,
        database=args.ch_database,
        user=args.ch_user,
        password=ch_password,
        max_bytes_per_query=args.max_bytes_per_query,
        max_execution_time=args.max_execution_time,
        timeout_secs=args.timeout_secs,
        max_retries=args.max_retries,
    )
    tdb = TrajectDbClient(
        base_url=args.tdb_url,
        api_key=tdb_api_key,
        timeout_secs=args.timeout_secs,
        max_retries=args.max_retries,
    )

    if args.shadow_diff:
        report = run_shadow_diff(
            ch=ch,
            tdb=tdb,
            tables=tables,
            sample_size=args.sample_size,
            float_tolerance=args.float_tolerance,
            cutoff_ts=args.cutoff_ts,
            overlap_secs=args.overlap_secs,
            cutoff_ts_col=args.cutoff_ts_col,
        )
        rendered = json.dumps(report, indent=2, sort_keys=True)
        print(rendered)
        if args.output_json:
            with open(args.output_json, "w", encoding="utf-8") as fh:
                fh.write(rendered + "\n")
        return 0 if report["parity_ok"] else 2

    journal = CheckpointJournal(args.checkpoint_db)
    try:
        report = run_migration(
            ch=ch,
            tdb=tdb,
            journal=journal,
            tables=tables,
            batch_size=batch_size,
            workers=workers,
            resume=args.resume,
            cutoff_ts=args.cutoff_ts,
            overlap_secs=args.overlap_secs,
            cutoff_ts_col=args.cutoff_ts_col,
        )
    except ValueError as exc:
        LOG.error("%s", exc)
        return 1
    finally:
        journal.close()

    rendered = json.dumps(report, indent=2, sort_keys=True)
    print(rendered)
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    return 2 if report.get("left_out_live", 0) > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
