"""
TrajectDB v0.3 Production Python SDK (Zero External Dependencies).

Features:
- Persistent HTTP/1.1 Keep-Alive connection pool (`http.client`)
- Full TLS 1.3 custom CA & mTLS client-certificate support (`ca_cert`, `client_cert`, `client_key`)
- Consistent `Authorization: Bearer <api_key>` authentication across ALL endpoints
- Automatic exponential backoff + jitter retries honoring `Retry-After` on 429/502/503/504
  with per-request `Idempotency-Key` protection against duplicate writes
- Safe `span()` context manager (telemetry errors are logged, NEVER masking user exceptions!)
- Asynchronous `BatchSpanProcessor` background exporter (bounded queue + periodic flush)
- Streaming Apache Arrow IPC (`query_arrow`, `export_rl_arrow`) with optional zero-copy `pyarrow`
- Streaming Zstd Parquet v2 export directly to disk (`export_parquet(..., out_path=...)`)
- Deterministic `(start_ns, span_id, trace_id)` keyset & Arrow-streaming `TorchTrajectoryDataset`
- First-class Voice, BotX/Robotics, Multimodal & 10,000-attribute span helpers
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import ctypes
import datetime
import email.utils
import functools
import http.client
import importlib.metadata
import io
import json
import logging
import math
import os
import platform
import queue
import random
import re
import socket
import ssl
import threading
import tempfile
import time
import urllib.parse
import uuid
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

try:
    __version__: str = importlib.metadata.version("trajectdb")
except importlib.metadata.PackageNotFoundError:
    __version__ = "1.13.2"

logger = logging.getLogger("trajectdb")


def _encode_path_segment(value: str, label: str = "path segment") -> str:
    """Validate and percent-encode a single dynamic URL path segment.

    Rejects empty strings, dot-traversal segments ('.', '..'), and ASCII control characters
    before encoding with `safe=""` so slashes and special bytes cannot escape the route segment.
    """
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if value in (".", "..") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(
            f"invalid {label}: path traversal segments ('.', '..') and control characters are forbidden"
        )
    return urllib.parse.quote(value, safe="")

_current_trace_id: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "trajectdb_trace_id", default=None
)
_current_span_id: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "trajectdb_span_id", default=None
)
_current_step: contextvars.ContextVar[int] = contextvars.ContextVar(
    "trajectdb_step", default=0
)

_RETRYABLE_STATUSES = {429, 502, 503, 504}

_READ_ONLY_POST_PATHS = frozenset(
    {
        "/api/v1/export/parquet",
        "/api/v1/flight/query",
        "/api/v1/arrow/query",
        "/api/v1/flight/rl",
        "/api/v1/arrow/rl",
        "/api/v1/rl/rollout-forest",
        "/api/v1/vectors/search",
        "/api/v1/experiments/diff",
        "/api/v1/search/hybrid",
        "/api/v1/failures/cluster",
        "/api/v1/memories/recall",
        "/api/v1/contamination/check",
        "/api/v1/merkle/scan-pii",
        "/api/v1/merkle/scan-patterns",
        "/api/v1/merkle/bm25",
        "/api/v1/merkle/causal-forks",
        "/api/v1/merkle/simulate-kv",
        "/api/v1/analytics/cohort-retention",
        "/api/v1/analytics/drift",
        "/api/v1/analytics/changepoints",
        "/api/v1/analytics/correlation",
        "/api/v1/compaction/rehydrate",
        "/api/v1/compaction/analyze",
        "/api/v1/security/prove/trace",
        "/api/v1/security/prove/erasure",
        "/api/v1/security/verify-proof",
        "/api/v1/branches/diff",
        "/api/v1/robotics/scenarios/mine",
        "/api/v1/robotics/video/slice",
        "/api/v1/robotics/spatial/query",
        "/api/v1/training/per/sample",
        "/api/v1/training/grpo/stream",
        "/api/v1/lake/query",
    }
)

_IDEMPOTENT_MUTATING_POST_PATHS = frozenset(
    {
        "/v1/traces",
        "/api/v1/spans",
        "/api/v1/spans/batch",
        "/api/v1/scores",
        "/api/v1/annotations",
        "/api/v1/memories",
        "/api/v1/blobs",
        "/api/v1/media",
        "/api/v1/media/image",
        "/api/v1/computer-use",
        "/api/v1/voice/sessions",
        "/api/v1/voice/turns",
        "/api/v1/robotics/frames",
        "/api/v1/robotics/plans",
        "/api/v1/robotics/mcap",
        "/api/v1/robotics/video/ingest",
        "/api/v1/robotics/spatial/ingest",
        "/api/v1/robotics/flight-recorder/policy",
        "/api/v1/training/per/priorities",
        "/api/v1/training/dlpack/export",
        "/api/v1/rl/generations",
        "/api/v1/rl/signals",
        "/api/v1/datasets",
        "/api/v1/datasets/promote",
        "/api/v1/experiments",
        "/api/v1/edge/sync",
        "/api/v1/compaction/record",
        "/api/v1/branches",
        "/api/v1/branches/merge",
        "/api/v1/branches/drop",
        "/api/v1/alerts",
        "/api/v1/alerts/drop",
        "/api/v1/streaming/rollups",
        "/api/v1/streaming/sources",
        "/api/v1/streaming/cdc-sinks",
        "/api/v1/cluster/geo/policies",
        "/api/v1/lake/external-tables",
        "/api/v1/vectors/build",
        "/api/v1/admin/flush",
        "/api/v1/admin/compact",
        "/api/v1/admin/vacuum",
        "/api/v1/admin/scrub",
        "/mcp",
    }
)


def _is_read_only_sql(payload: Any) -> bool:
    if isinstance(payload, dict):
        sql = payload.get("query") or payload.get("sql")
    elif isinstance(payload, str):
        sql = payload
    else:
        return False
    if not isinstance(sql, str):
        return False
    s = sql.lstrip()
    while s.startswith("--") or s.startswith("/*"):
        if s.startswith("--"):
            nl = s.find("\n")
            s = "" if nl < 0 else s[nl + 1 :].lstrip()
        else:
            end = s.find("*/")
            s = "" if end < 0 else s[end + 2 :].lstrip()
    first = s.split(None, 1)[0].upper() if s else ""
    return first in ("SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN")


def _classify_post_route(path: str, payload: Any) -> Tuple[bool, bool, bool]:
    """Return `(mutating, server_deduped, auto_retryable)` for a POST path."""
    norm = path.split("?", 1)[0].rstrip("/") or "/"
    if norm in _READ_ONLY_POST_PATHS:
        return (False, False, True)
    if norm == "/api/v1/query" or norm == "/":
        return (not _is_read_only_sql(payload), True, True)
    if (
        norm in _IDEMPOTENT_MUTATING_POST_PATHS
        or norm.startswith("/api/v1/media/tracks")
        or norm.startswith("/api/v1/replay/")
        or (norm.startswith("/api/v1/dictionaries/") and norm.endswith("/rows"))
        or (norm.startswith("/api/v1/iceberg/v1/namespaces/") and norm.endswith("/refs"))
    ):
        return (True, True, True)
    return (True, False, False)


def parse_retry_after(
    value: Optional[str],
    max_secs: float = 10.0,
    *,
    now: Optional[float] = None,
) -> Optional[float]:
    """Parse an HTTP `Retry-After` header (delta-seconds or RFC 7231 HTTP-date).

    Returns a non-negative delay in seconds capped at `max_secs`, or `None` if
    the value is missing or unparseable.
    """
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    cap = max(0.0, float(max_secs))
    try:
        secs = float(raw)
        if math.isfinite(secs) and secs >= 0.0:
            return min(secs, cap)
        return None
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    now_ts = time.time() if now is None else now
    delta = dt.timestamp() - now_ts
    return max(0.0, min(delta, cap))


class TrajectHttpError(RuntimeError):
    """HTTP error raised by TrajectDB server with status code and parsed body."""

    def __init__(self, status: int, body: str, path: str = ""):
        self.status = status
        self.body = body
        self.path = path
        super().__init__(f"TrajectDB HTTP {status} on {path}: {body}")


class AmbiguousWriteError(RuntimeError):
    """Raised when a keyed mutating request may have committed on the server
    but retries were exhausted (e.g., repeated `409` in-flight conflicts or a
    transport error/timeout after sending the request).

    Inspect `idempotency_key` to reconcile state or retry safely with the same key.
    """

    def __init__(
        self,
        message: str,
        *,
        idempotency_key: str,
        path: str = "",
        status: Optional[int] = None,
        body: str = "",
        cause: Optional[BaseException] = None,
    ):
        self.idempotency_key = idempotency_key
        self.path = path
        self.status = status
        self.body = body
        self.cause = cause
        super().__init__(message)


def new_trace_id() -> str:
    return uuid.uuid4().hex


def new_span_id() -> str:
    return uuid.uuid4().hex[:16]


def _build_ssl_context(
    ca_cert: Optional[str],
    client_cert: Optional[str],
    client_key: Optional[str],
    verify: bool,
) -> ssl.SSLContext:
    if not verify:
        ctx = ssl._create_unverified_context()
    elif ca_cert:
        ctx = ssl.create_default_context(cafile=ca_cert)
    else:
        ctx = ssl.create_default_context()
    if client_cert:
        ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
    return ctx


class _KeepAlivePool:
    """Thread-safe HTTP/1.1 Keep-Alive connection pool built strictly on stdlib `http.client`."""

    def __init__(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout: float,
        ssl_context: Optional[ssl.SSLContext],
        max_idle: int = 8,
    ):
        self.scheme = scheme
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.max_idle = max_idle
        self._lock = threading.Lock()
        self._idle: List[Tuple[http.client.HTTPConnection, float]] = []

    def acquire(self, timeout_override: Optional[float] = None) -> http.client.HTTPConnection:
        now = time.monotonic()
        with self._lock:
            while self._idle:
                conn, ts = self._idle.pop()
                if now - ts < 25.0 and conn.sock is not None:
                    eff_timeout = self.timeout if timeout_override is None else timeout_override
                    conn.timeout = eff_timeout
                    try:
                        conn.sock.settimeout(eff_timeout)
                    except Exception:
                        pass
                    return conn
                try:
                    conn.close()
                except Exception:
                    pass
        return self._new_conn(timeout_override=timeout_override)

    def _new_conn(self, timeout_override: Optional[float] = None) -> http.client.HTTPConnection:
        eff_timeout = self.timeout if timeout_override is None else timeout_override
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=eff_timeout,
                context=self.ssl_context,
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=eff_timeout)

    def release(self, conn: http.client.HTTPConnection, reusable: bool) -> None:
        if not reusable:
            try:
                conn.close()
            except Exception:
                pass
            return
        with self._lock:
            if len(self._idle) < self.max_idle:
                self._idle.append((conn, time.monotonic()))
                return
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self) -> None:
        with self._lock:
            conns = self._idle
            self._idle = []
        for conn, _ in conns:
            try:
                conn.close()
            except Exception:
                pass


def _copy_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _copy_json(v) for k, v in list(value.items())}
    if isinstance(value, (list, tuple)):
        return [_copy_json(item) for item in list(value)]
    return value


def _snapshot(value: Any) -> Any:
    try:
        return _copy_json(value)
    except Exception as exc:
        logger.warning("TrajectDB failed to snapshot span value: %s", exc)
        return value


class BatchSpanProcessor:
    """Asynchronous background span batcher (OTel BatchSpanProcessor semantics).

    Enqueues spans non-blockingly and flushes batches in the background so
    application latency is completely decoupled from telemetry network I/O.
    Tracks `exported_spans`, `dropped_spans` (queue full / closed), and
    `failed_spans` (failed export batches) separately, and invokes optional
    `on_drop` / `on_export_error` callbacks.
    """

    def __init__(
        self,
        client: "TrajectClient",
        *,
        max_batch_size: int = 256,
        flush_interval_secs: float = 2.0,
        max_queue_size: int = 10_000,
        on_drop: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_export_error: Optional[Callable[[List[Dict[str, Any]], Exception], None]] = None,
    ):
        self._client = client
        self._max_batch = max(1, max_batch_size)
        self._interval = max(0.05, flush_interval_secs)
        self._max_queue_size = max(1, max_queue_size)
        self._queue: queue.Queue[Optional[Dict[str, Any]]] = queue.Queue(
            maxsize=self._max_queue_size
        )
        self._on_drop = on_drop
        self._on_export_error = on_export_error
        self._stop = threading.Event()
        self._abort_now = threading.Event()
        self._flush_req = threading.Event()
        self._flush_done = threading.Event()
        self._shutdown_deadline: Optional[float] = None
        self._state_lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._active_conn: Optional[http.client.HTTPConnection] = None
        self.dropped_spans = 0
        self.failed_spans = 0
        self.exported_spans = 0
        self._thread = threading.Thread(
            target=self._run, name="trajectdb-batch-exporter", daemon=True
        )
        self._thread.start()

    def _notify_drop(self, span: Dict[str, Any]) -> None:
        if self._on_drop is not None:
            try:
                self._on_drop(span)
            except Exception as cb_exc:
                logger.warning("TrajectDB BatchSpanProcessor on_drop callback error: %s", cb_exc)

    def _notify_export_error(self, batch: List[Dict[str, Any]], exc: Exception) -> None:
        if self._on_export_error is not None:
            try:
                self._on_export_error(list(batch), exc)
            except Exception as cb_exc:
                logger.warning(
                    "TrajectDB BatchSpanProcessor on_export_error callback error: %s", cb_exc
                )

    def _set_active_conn(self, conn: Optional[http.client.HTTPConnection]) -> None:
        with self._conn_lock:
            self._active_conn = conn
            should_abort = self._abort_now.is_set()
        if should_abort and conn is not None:
            self._force_close_conn(conn)

    @staticmethod
    def _force_close_conn(conn: http.client.HTTPConnection) -> None:
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        try:
            conn.close()
        except Exception:
            pass

    def _abort_active_conn(self) -> None:
        with self._conn_lock:
            conn = self._active_conn
        if conn is not None:
            self._force_close_conn(conn)

    def enqueue(self, span: Dict[str, Any]) -> bool:
        if self._stop.is_set() or self._queue.full():
            with self._state_lock:
                self.dropped_spans += 1
            self._notify_drop(span)
            return False
        snapshot = _snapshot(span)
        dropped = False
        with self._state_lock:
            if self._stop.is_set():
                self.dropped_spans += 1
                dropped = True
            else:
                try:
                    self._queue.put_nowait(snapshot)
                except queue.Full:
                    self.dropped_spans += 1
                    dropped = True
        if dropped:
            self._notify_drop(span)
            return False
        return True

    def flush(self, timeout: float = 10.0) -> None:
        if self._stop.is_set():
            return
        self._flush_done.clear()
        self._flush_req.set()
        self._flush_done.wait(timeout=timeout)

    def close(self, timeout: float = 10.0) -> None:
        """Stop the background exporter, flush within `timeout`, and guarantee thread exit."""
        self.shutdown(timeout=timeout)

    def shutdown(self, timeout: float = 10.0) -> None:
        total_timeout = max(0.0, float(timeout))
        deadline = time.monotonic() + total_timeout
        with self._state_lock:
            self._shutdown_deadline = deadline
            self._stop.set()
        self._flush_req.set()

        if total_timeout > 0.0:
            grace = max(0.0, total_timeout * 0.7)
            self._thread.join(timeout=grace)

        if self._thread.is_alive():
            self._abort_now.set()
            self._abort_active_conn()
            # Keep re-aborting briefly in case the thread was transitioning between retries.
            abort_end = max(deadline, time.monotonic() + 0.5)
            while self._thread.is_alive() and time.monotonic() < abort_end:
                self._abort_active_conn()
                self._thread.join(timeout=0.05)

    def _drain_batch(self) -> List[Dict[str, Any]]:
        batch: List[Dict[str, Any]] = []
        while len(batch) < self._max_batch:
            try:
                item = self._queue.get_nowait()
                if item is not None:
                    batch.append(item)
            except queue.Empty:
                break
        return batch

    def _drain_all_remaining(self) -> List[Dict[str, Any]]:
        rem: List[Dict[str, Any]] = []
        while True:
            try:
                item = self._queue.get_nowait()
                if item is not None:
                    rem.append(item)
            except queue.Empty:
                break
        return rem

    def _export(self, batch: List[Dict[str, Any]]) -> None:
        if not batch:
            return
        timeout_override: Optional[float] = None
        if self._stop.is_set() and self._shutdown_deadline is not None:
            remaining = self._shutdown_deadline - time.monotonic()
            if remaining <= 0.0 or self._abort_now.is_set():
                exc = TimeoutError("TrajectDB BatchSpanProcessor shutdown timeout exceeded")
                self.failed_spans += len(batch)
                logger.warning("TrajectDB BatchSpanProcessor export aborted (%d spans): %s", len(batch), exc)
                self._notify_export_error(batch, exc)
                return
            timeout_override = min(self._client.timeout, max(0.05, remaining))
        try:
            self._client._request_raw(
                "POST",
                "/api/v1/spans/batch",
                {"spans": batch},
                stop_event=self._abort_now,
                timeout_override=timeout_override,
                deadline=self._shutdown_deadline if self._stop.is_set() else None,
                active_conn_cb=self._set_active_conn,
            )
            self.exported_spans += len(batch)
        except Exception as exc:
            self.failed_spans += len(batch)
            logger.warning("TrajectDB BatchSpanProcessor export error (%d spans): %s", len(batch), exc)
            self._notify_export_error(batch, exc)

    def _run(self) -> None:
        while not self._stop.is_set():
            triggered = self._flush_req.wait(timeout=self._interval)
            while not self._abort_now.is_set():
                batch = self._drain_batch()
                if not batch:
                    break
                self._export(batch)
                if self._stop.is_set():
                    break
            if triggered:
                self._flush_req.clear()
                self._flush_done.set()
        # Final bounded drain on shutdown
        while not self._abort_now.is_set():
            if self._shutdown_deadline is not None and time.monotonic() >= self._shutdown_deadline:
                break
            batch = self._drain_batch()
            if not batch:
                break
            self._export(batch)
        # Account for any unsent spans left in the queue after abort/deadline
        leftover = self._drain_all_remaining()
        if leftover:
            exc = TimeoutError("TrajectDB BatchSpanProcessor closed with unsent spans")
            self.failed_spans += len(leftover)
            logger.warning("TrajectDB BatchSpanProcessor dropped %d unsent spans on close", len(leftover))
            self._notify_export_error(leftover, exc)
        self._flush_done.set()


class TrajectClient:
    """Production zero-dependency HTTP/1.1 + TLS 1.3/mTLS client for TrajectDB v0.3."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:4318",
        timeout: float = 30.0,
        api_key: Optional[str] = None,
        *,
        ca_cert: Optional[str] = None,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        verify: bool = True,
        max_retries: int = 3,
        backoff_base_secs: float = 0.2,
        backoff_max_secs: float = 10.0,
        batch_export: bool = False,
        batch_size: int = 256,
        batch_flush_secs: float = 2.0,
        max_queue_size: int = 10_000,
        on_drop: Optional[Callable[[Dict[str, Any]], None]] = None,
        on_export_error: Optional[Callable[[List[Dict[str, Any]], Exception], None]] = None,
    ):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid TrajectDB base_url: {base_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self.timeout = timeout
        self.api_key = api_key
        self.max_retries = max(0, max_retries)
        self.backoff_base_secs = max(0.01, backoff_base_secs)
        self.backoff_max_secs = max(self.backoff_base_secs, backoff_max_secs)
        self._on_drop = on_drop
        self._on_export_error = on_export_error
        self._sync_failed_spans = 0
        self._closed_batch_processor: Optional[BatchSpanProcessor] = None
        self._ssl_ctx = (
            _build_ssl_context(ca_cert, client_cert, client_key, verify)
            if self._scheme == "https"
            else None
        )
        self._pool = _KeepAlivePool(
            self._scheme,
            self._host,
            self._port,
            self.timeout,
            self._ssl_ctx,
        )
        self.batch_processor: Optional[BatchSpanProcessor] = (
            BatchSpanProcessor(
                self,
                max_batch_size=batch_size,
                flush_interval_secs=batch_flush_secs,
                max_queue_size=max_queue_size,
                on_drop=on_drop,
                on_export_error=on_export_error,
            )
            if batch_export
            else None
        )

    @property
    def failed_spans(self) -> int:
        proc = self.batch_processor or self._closed_batch_processor
        return self._sync_failed_spans + (proc.failed_spans if proc is not None else 0)

    @property
    def dropped_spans(self) -> int:
        proc = self.batch_processor or self._closed_batch_processor
        return proc.dropped_spans if proc is not None else 0

    def close(self, timeout: float = 10.0) -> None:
        proc = self.batch_processor
        if proc is not None:
            self._closed_batch_processor = proc
            proc.close(timeout=timeout)
            self.batch_processor = None
        self._pool.close_all()

    def __enter__(self) -> "TrajectClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _build_headers(
        self,
        content_type: Optional[str],
        extra_headers: Optional[Dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, str]:
        hdrs: Dict[str, str] = {"Connection": "keep-alive"}
        if content_type:
            hdrs["Content-Type"] = content_type
        if self.api_key:
            hdrs["Authorization"] = f"Bearer {self.api_key}"
        if idempotency_key:
            hdrs["Idempotency-Key"] = idempotency_key
        if extra_headers:
            hdrs.update(extra_headers)
        return hdrs

    def _retry_sleep(
        self,
        attempt: int,
        retry_after: Optional[str],
        *,
        stop_event: Optional[threading.Event] = None,
        deadline: Optional[float] = None,
    ) -> bool:
        """Sleep before a retry attempt. Returns `False` if interrupted by stop/deadline."""
        parsed = parse_retry_after(retry_after, self.backoff_max_secs)
        if parsed is not None:
            delay = parsed
        else:
            cap = min(self.backoff_max_secs, self.backoff_base_secs * (2 ** attempt))
            delay = random.uniform(cap * 0.25, cap)
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return False
            delay = min(delay, remaining)
        if stop_event is not None:
            return not stop_event.wait(timeout=delay)
        if delay > 0.0:
            time.sleep(delay)
        return True

    def _request_raw(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        content_type: Optional[str] = "application/json",
        extra_headers: Optional[Dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
        stream_to_file: Optional[Any] = None,
        stop_event: Optional[threading.Event] = None,
        timeout_override: Optional[float] = None,
        deadline: Optional[float] = None,
        active_conn_cb: Optional[Callable[[Optional[http.client.HTTPConnection]], None]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        full_path = f"{self._base_path}{path}"
        data: Optional[bytes] = None
        if payload is not None:
            data = (
                bytes(payload)
                if isinstance(payload, (bytes, bytearray))
                else json.dumps(payload).encode("utf-8")
            )
        method_upper = method.upper()
        if method_upper == "POST":
            mutating, server_deduped, auto_retryable = _classify_post_route(path, payload)
            if idempotency_key is None and server_deduped:
                idempotency_key = uuid.uuid4().hex
            # Non-allowlisted POST routes are never auto-retried after send unless
            # the caller explicitly supplies an Idempotency-Key.
            can_retry_after_send = auto_retryable or (idempotency_key is not None)
        else:
            mutating = method_upper in ("PUT", "PATCH", "DELETE")
            can_retry_after_send = True

        headers = self._build_headers(
            content_type if data is not None else None,
            extra_headers=extra_headers,
            idempotency_key=idempotency_key,
        )

        last_exc: Optional[Exception] = None
        outcome_ambiguous = False
        for attempt in range(self.max_retries + 1):
            if stop_event is not None and stop_event.is_set():
                break
            eff_timeout = timeout_override
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    last_exc = TimeoutError("request deadline exceeded")
                    break
                eff_timeout = min(self.timeout if eff_timeout is None else eff_timeout, max(0.05, rem))

            conn = self._pool.acquire(timeout_override=eff_timeout)
            if active_conn_cb is not None:
                active_conn_cb(conn)
            reusable = False
            request_sent = False
            try:
                if getattr(conn, "sock", False) is None:
                    conn.connect()
                request_sent = True
                conn.request(method_upper, full_path, body=data, headers=headers)
                resp = conn.getresponse()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                status = resp.status
                wants_close = "close" in resp_headers.get("connection", "").lower()
                retry_after_hdr = resp_headers.get("retry-after")

                is_inflight_409 = (
                    status == 409
                    and idempotency_key is not None
                    and bool(retry_after_hdr and retry_after_hdr.strip())
                )
                if is_inflight_409:
                    outcome_ambiguous = True
                    body_bytes = resp.read()
                    reusable = not wants_close
                    self._pool.release(conn, reusable)
                    if active_conn_cb is not None:
                        active_conn_cb(None)
                    if attempt < self.max_retries and self._retry_sleep(
                        attempt, retry_after_hdr, stop_event=stop_event, deadline=deadline
                    ):
                        continue
                    body_text = body_bytes.decode("utf-8", errors="replace")
                    raise AmbiguousWriteError(
                        f"TrajectDB write outcome unknown after {attempt + 1} attempts on {path} "
                        f"(HTTP 409 in-flight conflict, Idempotency-Key={idempotency_key}): {body_text}",
                        idempotency_key=idempotency_key,
                        path=path,
                        status=409,
                        body=body_text,
                    )

                if status in _RETRYABLE_STATUSES and can_retry_after_send and attempt < self.max_retries:
                    resp.read()
                    reusable = not wants_close
                    self._pool.release(conn, reusable)
                    if active_conn_cb is not None:
                        active_conn_cb(None)
                    if self._retry_sleep(
                        attempt, retry_after_hdr, stop_event=stop_event, deadline=deadline
                    ):
                        continue
                    # Stopped or deadline reached while waiting to retry
                    if outcome_ambiguous and idempotency_key is not None:
                        raise AmbiguousWriteError(
                            f"TrajectDB write outcome unknown on {path} "
                            f"(HTTP {status}, Idempotency-Key={idempotency_key})",
                            idempotency_key=idempotency_key,
                            path=path,
                            status=status,
                        )
                    raise TrajectHttpError(status, "", path)

                if stream_to_file is not None and 200 <= status < 300:
                    # A retry starts a fresh response, not a range continuation.
                    stream_to_file.seek(0)
                    stream_to_file.truncate()
                    written = 0
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        stream_to_file.write(chunk)
                        written += len(chunk)
                    # HTTPResponse.read(size) can return EOF on a short fixed-length body.
                    if "content-length" in resp_headers and "transfer-encoding" not in resp_headers:
                        size = resp_headers["content-length"]
                        if not size.isdecimal():
                            raise http.client.HTTPException("invalid Content-Length")
                        expected = int(size)
                        if written < expected:
                            raise http.client.IncompleteRead(b"", expected - written)
                        if written > expected:
                            raise http.client.HTTPException("response exceeds Content-Length")
                    body = b""
                else:
                    body = resp.read()
                reusable = not wants_close
                self._pool.release(conn, reusable)
                if active_conn_cb is not None:
                    active_conn_cb(None)

                if status >= 400 or (stream_to_file is not None and not 200 <= status < 300):
                    body_text = body.decode("utf-8", errors="replace")
                    if status in _RETRYABLE_STATUSES and outcome_ambiguous and idempotency_key is not None:
                        raise AmbiguousWriteError(
                            f"TrajectDB write outcome unknown after {attempt + 1} attempts on {path} "
                            f"(HTTP {status}, Idempotency-Key={idempotency_key}): {body_text}",
                            idempotency_key=idempotency_key,
                            path=path,
                            status=status,
                            body=body_text,
                        )
                    raise TrajectHttpError(status, body_text, path)
                return status, resp_headers, body
            except (TrajectHttpError, AmbiguousWriteError):
                if active_conn_cb is not None:
                    active_conn_cb(None)
                raise
            except (
                http.client.HTTPException,
                OSError,
                socket.timeout,
                TimeoutError,
                ConnectionError,
            ) as exc:
                self._pool.release(conn, False)
                if active_conn_cb is not None:
                    active_conn_cb(None)
                last_exc = exc
                if request_sent and mutating and idempotency_key is not None:
                    outcome_ambiguous = True
                may_retry = (not request_sent) or can_retry_after_send
                if may_retry and attempt < self.max_retries and self._retry_sleep(
                    attempt, None, stop_event=stop_event, deadline=deadline
                ):
                    continue
                if outcome_ambiguous and idempotency_key is not None:
                    raise AmbiguousWriteError(
                        f"TrajectDB write outcome unknown after {attempt + 1} attempts on {path} "
                        f"(transport error: {exc}, Idempotency-Key={idempotency_key})",
                        idempotency_key=idempotency_key,
                        path=path,
                        cause=exc,
                    ) from exc
                raise
        if outcome_ambiguous and idempotency_key is not None:
            raise AmbiguousWriteError(
                f"TrajectDB write outcome unknown on {path} "
                f"(Idempotency-Key={idempotency_key}): {last_exc}",
                idempotency_key=idempotency_key,
                path=path,
                cause=last_exc,
            ) from last_exc
        if last_exc is not None:
            raise last_exc
        raise TimeoutError(f"TrajectDB request aborted on {path}")

    def _open_stream(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        content_type: str = "application/json",
    ) -> Tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        """Open a live streaming HTTP response (caller drains and closes/releases)."""
        full_path = f"{self._base_path}{path}"
        data = (
            bytes(payload)
            if isinstance(payload, (bytes, bytearray))
            else (json.dumps(payload).encode("utf-8") if payload is not None else None)
        )
        headers = self._build_headers(content_type if data is not None else None)
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            conn = self._pool.acquire()
            try:
                conn.request(method, full_path, body=data, headers=headers)
                resp = conn.getresponse()
                if resp.status in _RETRYABLE_STATUSES and attempt < self.max_retries:
                    retry_after = resp.getheader("Retry-After")
                    resp.read()
                    self._pool.release(conn, False)
                    self._retry_sleep(attempt, retry_after)
                    continue
                if resp.status >= 400:
                    body = resp.read().decode("utf-8", errors="replace")
                    self._pool.release(conn, False)
                    raise TrajectHttpError(resp.status, body, path)
                return conn, resp
            except TrajectHttpError:
                raise
            except (http.client.HTTPException, OSError, TimeoutError, ConnectionError) as exc:
                self._pool.release(conn, False)
                last_exc = exc
                if attempt < self.max_retries:
                    self._retry_sleep(attempt, None)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def _req(
        self,
        method: str,
        path: str,
        payload: Any = None,
        content_type: str = "application/json",
    ) -> Any:
        _, _, raw = self._request_raw(method, path, payload, content_type=content_type)
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def _req_bytes(self, method: str, path: str, payload: Any = None) -> bytes:
        _, _, raw = self._request_raw(method, path, payload)
        return raw

    # ── Core Health, Stats, Ingest & Query APIs ─────────────────────────────────────────

    def health(self) -> Dict[str, Any]:
        return self._req("GET", "/health")

    def ready(self) -> Dict[str, Any]:
        return self._req("GET", "/readyz")

    def stats(self) -> Dict[str, Any]:
        return self._req("GET", "/api/v1/stats")

    def ingest_span(self, span: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/spans", span)

    def ingest_spans(self, spans: List[Dict[str, Any]]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/spans/batch", {"spans": spans})

    def ingest_otlp_json(self, otlp_payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/v1/traces", otlp_payload)

    def ingest_wide_span(
        self,
        trace_id: str,
        name: str,
        attributes: Dict[str, Any],
        *,
        kind: str = "CUSTOM",
        user_id: str = "",
        conversation_id: str = "",
        agent_name: str = "",
        embodiment_id: str = "",
        span_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest a span with arbitrary wide telemetry attributes (1,000-10,000+ keys)."""
        now = time.time_ns()
        return self.ingest_span(
            {
                "trace_id": trace_id,
                "span_id": span_id or new_span_id(),
                "name": name,
                "kind": kind,
                "user_id": user_id,
                "conversation_id": conversation_id,
                "agent_name": agent_name,
                "embodiment_id": embodiment_id,
                "start_ns": now,
                "end_ns": now,
                "status": "OK",
                "attributes": attributes,
            }
        )

    def log_score(
        self,
        trace_id: str,
        name: str,
        value: Any,
        *,
        span_id: Optional[str] = None,
        source: str = "HEURISTIC",
        rationale: str = "",
        experiment_id: str = "",
        dataset_item_id: str = "",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "trace_id": trace_id,
            "name": name,
            "value": value,
            "source": source,
            "rationale": rationale,
            "experiment_id": experiment_id,
            "dataset_item_id": dataset_item_id,
        }
        if span_id:
            body["span_id"] = span_id
        return self._req("POST", "/api/v1/scores", body)

    def query(self, sql: str) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/query", {"query": sql})

    def query_arrow_chunks(self, sql: str, chunk_size: int = 65536) -> Iterator[bytes]:
        """Stream raw Apache Arrow IPC Stream chunks from `/api/v1/flight/query`."""
        conn, resp = self._open_stream("POST", "/api/v1/flight/query", {"query": sql})
        wants_close = "close" in (resp.getheader("Connection") or "").lower()
        try:
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                yield chunk
            self._pool.release(conn, not wants_close)
        except Exception:
            self._pool.release(conn, False)
            raise

    def query_arrow(self, sql: str, *, as_pyarrow: bool = True) -> Any:
        """Execute SQL and return a streaming `pyarrow.RecordBatchStreamReader` (if `pyarrow` is installed
        and `as_pyarrow=True`), or raw Apache Arrow IPC Stream bytes."""
        if as_pyarrow:
            try:
                import pyarrow.ipc as pa_ipc  # type: ignore

                conn, resp = self._open_stream("POST", "/api/v1/flight/query", {"query": sql})
                # Wrap response so closing the Arrow reader releases the underlying connection!
                raw_bytes = resp.read()
                wants_close = "close" in (resp.getheader("Connection") or "").lower()
                self._pool.release(conn, not wants_close)
                return pa_ipc.open_stream(io.BytesIO(raw_bytes))
            except ImportError:
                pass
        return b"".join(self.query_arrow_chunks(sql))

    def export_rl_arrow(
        self,
        *,
        mode: str = "GRPO",
        min_policy_version: Optional[int] = None,
        exclude_eval_dataset: Optional[str] = None,
        contamination_threshold: float = 0.35,
        canaries: Optional[List[str]] = None,
        as_pyarrow: bool = True,
    ) -> Any:
        """Stream RLVR/GRPO/DPO training rollouts as Apache Arrow IPC from `/api/v1/flight/rl`."""
        body: Dict[str, Any] = {
            "mode": mode,
            "contamination_threshold": contamination_threshold,
        }
        if min_policy_version is not None:
            body["min_policy_version"] = min_policy_version
        if exclude_eval_dataset:
            body["exclude_eval_dataset"] = exclude_eval_dataset
        if canaries:
            body["canaries"] = canaries
        raw = self._req_bytes("POST", "/api/v1/flight/rl", body)
        if as_pyarrow:
            try:
                import pyarrow.ipc as pa_ipc  # type: ignore

                return pa_ipc.open_stream(io.BytesIO(raw))
            except ImportError:
                pass
        return raw

    def query_rollout_forest(
        self,
        prompt_group: Optional[str] = None,
        project_id: Optional[str] = None,
        gamma: float = 0.99,
        gae_lambda: float = 0.95,
        method: str = "grpo",
        limit: Optional[int] = None,
        hydrate_top_k: int = 0,
    ) -> Dict[str, Any]:
        """Query the Merkle-DAG RLVR/GRPO rollout forest with exact prefix credit assignment."""
        body: Dict[str, Any] = {
            "gamma": gamma,
            "gae_lambda": gae_lambda,
            "method": method,
            "hydrate_top_k": hydrate_top_k,
        }
        if prompt_group is not None:
            body["prompt_group"] = prompt_group
        if project_id is not None:
            body["project_id"] = project_id
        if limit is not None:
            body["limit"] = limit
        return self._req("POST", "/api/v1/rl/rollout-forest", body)

    def stream_rlvr_rollouts(
        self,
        prompt_group: Optional[str] = None,
        project_id: Optional[str] = None,
        gamma: float = 0.99,
        method: str = "grpo",
        batch_size: int = 256,
        limit: Optional[int] = None,
        format: str = "json",
        *,
        gae_lambda: float = 0.95,
        hydrate_top_k: int = 0,
    ) -> Iterator[Any]:
        """Yield RLVR rollout advantage batches in JSON or zero-copy Arrow IPC format.

        - `format="json"` (default): fetches `/api/v1/rl/rollout-forest` and yields slices of
          `batch_size` rollout row dicts.
        - `format="arrow"`: sends `Accept: application/vnd.apache.arrow.stream` and decodes via
          optional `pyarrow.ipc.open_stream` when `pyarrow` is installed (yielding slices of
          `pyarrow.RecordBatch` up to `batch_size` rows, or raw IPC bytes if `pyarrow` is absent).
        """
        bs = max(1, int(batch_size))
        fmt = (format or "json").strip().lower()
        body: Dict[str, Any] = {
            "gamma": gamma,
            "gae_lambda": gae_lambda,
            "method": method,
            "hydrate_top_k": hydrate_top_k,
        }
        if prompt_group is not None:
            body["prompt_group"] = prompt_group
        if project_id is not None:
            body["project_id"] = project_id
        if limit is not None:
            body["limit"] = limit

        if fmt in ("arrow", "ipc", "arrow_ipc"):
            _, resp_headers, raw = self._request_raw(
                "POST",
                "/api/v1/rl/rollout-forest",
                body,
                extra_headers={"Accept": "application/vnd.apache.arrow.stream"},
            )
            if not raw:
                return
            ctype = resp_headers.get("content-type", "").lower()
            looks_json = "json" in ctype or raw[:1] in (b"{", b"[")
            if not looks_json:
                try:
                    import pyarrow.ipc as pa_ipc  # type: ignore

                    reader = pa_ipc.open_stream(io.BytesIO(raw))
                    for batch in reader:
                        nrows = batch.num_rows
                        for off in range(0, nrows, bs):
                            yield batch.slice(off, min(bs, nrows - off))
                    return
                except ImportError:
                    yield raw
                    return
            payload = json.loads(raw.decode("utf-8"))
        else:
            payload = self.query_rollout_forest(
                prompt_group=prompt_group,
                project_id=project_id,
                gamma=gamma,
                gae_lambda=gae_lambda,
                method=method,
                limit=limit,
                hydrate_top_k=hydrate_top_k,
            )

        rows = payload.get("rows") if isinstance(payload, dict) else payload
        if rows is None and isinstance(payload, dict):
            rows = payload.get("nodes", [])
        if not rows:
            return
        for off in range(0, len(rows), bs):
            yield rows[off : off + bs]

    def export_parquet(
        self,
        sql: str,
        out_path: Optional[str] = None,
    ) -> bytes:
        """Stream any SQL/ATQL query result as Zstd-compressed Apache Parquet v2.

        With `out_path`, stream 64 KiB chunks to a temporary file, then atomically
        replace the destination after a successful download. Return `b""` on success.
        """
        if out_path is not None:
            destination = os.path.abspath(out_path)
            temp = tempfile.NamedTemporaryFile(
                mode="wb", dir=os.path.dirname(destination), prefix=".trajectdb-export-", delete=False
            )
            try:
                with temp:
                    self._request_raw("POST", "/api/v1/export/parquet", {"sql": sql}, stream_to_file=temp)
                    temp.flush()
                    os.fsync(temp.fileno())
                # NamedTemporaryFile is 0600; keep the replaced file's mode, or use the umask default.
                try:
                    mode = os.stat(destination).st_mode & 0o7777
                except FileNotFoundError:
                    umask = os.umask(0)
                    os.umask(umask)
                    mode = 0o666 & ~umask
                os.chmod(temp.name, mode)
                os.replace(temp.name, destination)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temp.name)
                raise
            return b""
        return self._req_bytes("POST", "/api/v1/export/parquet", {"sql": sql})

    def build_ivf_index(
        self,
        items: List[Dict[str, Any]],
        dim: Optional[int] = None,
        metric: str = "cosine",
        nlist: int = 0,
        store_exact_f32: bool = True,
    ) -> Dict[str, Any]:
        """Build a disk/S3-paged `.tivf` IVF-RaBitQ vector index on the server."""
        req: Dict[str, Any] = {
            "items": items,
            "metric": metric,
            "nlist": nlist,
            "store_exact_f32": store_exact_f32,
        }
        if dim is not None:
            req["dim"] = dim
        return self._req("POST", "/api/v1/vectors/build", req)

    def vector_search(
        self,
        vector: List[float],
        k: int = 10,
        nprobe: int = 0,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute RLS-enforced `.tivf` vector Top-K search over HTTP (single-node or Coordinator)."""
        req: Dict[str, Any] = {"vector": vector, "k": k, "nprobe": nprobe}
        if tenant_id is not None:
            req["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/vectors/search", req)

    def vector_summary(self) -> Optional[Dict[str, Any]]:
        """Return attached `.tivf` index footprint & metadata summary."""
        return self._req("GET", "/api/v1/vectors/summary")

    def trace_tree(self, trace_id: str) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/traces/{_encode_path_segment(trace_id, 'trace_id')}/tree")

    def prompt_cache_report(self, trace_id: str) -> Dict[str, Any]:
        return self._req("GET", f"/api/v1/traces/{_encode_path_segment(trace_id, 'trace_id')}/cache")

    def diff_experiments(self, exp_a: str, exp_b: str, metric: str = "correctness") -> Dict[str, Any]:
        return self._req(
            "POST",
            "/api/v1/experiments/diff",
            {"exp_a": exp_a, "exp_b": exp_b, "metric": metric},
        )

    def create_replay_plan(self, trace_id: str, step: int) -> Dict[str, Any]:
        return self._req(
            "POST", f"/api/v1/replay/{_encode_path_segment(trace_id, 'trace_id')}/{step}", {}
        )

    def promote_dataset(self, name: str, trace_ids: List[str], description: str = "") -> Dict[str, Any]:
        return self._req(
            "POST",
            "/api/v1/datasets/promote",
            {"name": name, "trace_ids": trace_ids, "description": description},
        )

    def hybrid_search(self, query: str, limit: int = 10) -> List[Dict[str, Any]]:
        return self._req("POST", "/api/v1/search/hybrid", {"query": query, "limit": limit})

    def cluster_failures(self, k: int = 3, experiment_id: Optional[str] = None) -> List[Dict[str, Any]]:
        body: Dict[str, Any] = {"k": k}
        if experiment_id:
            body["experiment_id"] = experiment_id
        return self._req("POST", "/api/v1/failures/cluster", body)

    def flush(self) -> Dict[str, Any]:
        if self.batch_processor is not None:
            self.batch_processor.flush()
        return self._req("POST", "/api/v1/admin/flush", {})

    def compact(self) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/admin/compact", {})

    def vacuum(self) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/admin/vacuum", {})

    def verify_integrity(self) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/admin/scrub", {})

    # ── Multimodal, Voice, BotX/Robotics & RLVR APIs ───────────────────────────────────

    def upload_media(
        self,
        trace_id: str,
        raw_bytes: bytes,
        *,
        modality: str = "SCREENSHOT",
        mime_type: str = "image/png",
        asset_id: Optional[str] = None,
        span_id: Optional[str] = None,
        user_id: str = "",
        transcript: str = "",
        caption: str = "",
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "trace_id": trace_id,
            "modality": modality,
            "mime_type": mime_type,
            "user_id": user_id,
            "transcript": transcript,
            "caption": caption,
            "data_base64": base64.b64encode(raw_bytes).decode("ascii"),
        }
        if asset_id:
            body["asset_id"] = asset_id
        if span_id:
            body["span_id"] = span_id
        return self._req("POST", "/api/v1/media", body)

    def download_media(self, blob_hash: str) -> bytes:
        return self._req_bytes("GET", f"/api/v1/media/{_encode_path_segment(blob_hash, 'blob_hash')}")

    def log_computer_action(self, action: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/computer-use", action)

    def trace_timeline(self, trace_id: str) -> List[Dict[str, Any]]:
        return self._req(
            "GET", f"/api/v1/traces/{_encode_path_segment(trace_id, 'trace_id')}/timeline"
        )

    def put_memory(self, memory: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/memories", memory)

    def recall_memory(
        self, query: str, *, user_id: Optional[str] = None, as_of_ns: Optional[int] = None, limit: int = 10
    ) -> List[Dict[str, Any]]:
        body: Dict[str, Any] = {"query": query, "limit": limit}
        if user_id:
            body["user_id"] = user_id
        if as_of_ns is not None:
            body["as_of_ns"] = as_of_ns
        return self._req("POST", "/api/v1/memories/recall", body)

    def log_sensor_frame(self, frame: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/robotics/frames", frame)

    def log_rl_signal(self, signal: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/rl/signals", signal)

    def log_voice_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/voice/sessions", session)

    def log_voice_turn(self, turn: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/voice/turns", turn)

    def analyze_voice(self, target_id: str) -> Dict[str, Any]:
        return self._req(
            "GET", f"/api/v1/voice/analyze/{_encode_path_segment(target_id, 'target_id')}"
        )

    def create_media_track(self, track: Dict[str, Any]) -> Dict[str, Any]:
        return self._req("POST", "/api/v1/media/tracks", track)

    def append_media_chunk(
        self,
        track_id: str,
        start_ms: int,
        end_ms: int,
        raw_bytes: bytes,
        transcript: str = "",
        embedding: Optional[List[float]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "start_ms": start_ms,
            "end_ms": end_ms,
            "data_b64": base64.b64encode(raw_bytes).decode("ascii"),
        }
        if transcript:
            body["transcript"] = transcript
        if embedding is not None:
            body["embedding"] = embedding
        return self._req(
            "POST",
            f"/api/v1/media/tracks/{_encode_path_segment(track_id, 'track_id')}/chunks",
            body,
        )

    def slice_audio_wav(self, track_id: str, start_ms: int, end_ms: int) -> bytes:
        """Slice `[start_ms, end_ms]` as a RIFF/WAVE `.wav` clip (capped at 64 MiB; raises HTTP 413 if larger)."""
        path = (
            f"/api/v1/media/tracks/{_encode_path_segment(track_id, 'track_id')}/slice"
            f"?start_ms={start_ms}&end_ms={end_ms}&format=wav"
        )
        return self._req_bytes("GET", path)

    def sync_multimodal(
        self, trace_id: str, start_ms: Optional[int] = None, end_ms: Optional[int] = None
    ) -> Dict[str, Any]:
        params = []
        if start_ms is not None:
            params.append(f"start_ms={start_ms}")
        if end_ms is not None:
            params.append(f"end_ms={end_ms}")
        qs = ("?" + "&".join(params)) if params else ""
        return self._req(
            "GET", f"/api/v1/multimodal/sync/{_encode_path_segment(trace_id, 'trace_id')}{qs}"
        )

    def check_contamination(
        self,
        dataset_name: str,
        *,
        version: Optional[int] = None,
        min_ngram_containment: float = 0.5,
        min_minhash_jaccard: float = 0.4,
        canaries: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "dataset": dataset_name,
            "min_ngram_containment": min_ngram_containment,
            "min_minhash_jaccard": min_minhash_jaccard,
        }
        if version is not None:
            body["version"] = version
        if canaries:
            body["canaries"] = canaries
        return self._req("POST", "/api/v1/contamination/check", body)

    # ── Factorized Merkle-DAG Query Algebra & Vectorized Analytics (v1.8.0) ─────────────

    def scan_merkle_pii(
        self,
        *,
        tenant: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Run O(|V|) homomorphic Boolean-semiring PII & secret detection over the Merkle-DAG."""
        body: Dict[str, Any] = {}
        if tenant is not None:
            body["tenant"] = tenant
        if limit is not None:
            body["limit"] = limit
        return self._req("POST", "/api/v1/merkle/scan-pii", body)

    def scan_merkle_patterns(
        self,
        patterns: List[str],
        *,
        case_insensitive: bool = False,
        tenant: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Run O(|V|) 64-slot Boolean-semiring multi-pattern scan across shared Merkle-DAG prefixes."""
        body: Dict[str, Any] = {
            "patterns": list(patterns),
            "case_insensitive": case_insensitive,
        }
        if tenant is not None:
            body["tenant"] = tenant
        if limit is not None:
            body["limit"] = limit
        return self._req("POST", "/api/v1/merkle/scan-patterns", body)

    def search_merkle_bm25(
        self,
        query: str,
        *,
        top_k: int = 20,
        k1: Optional[float] = None,
        b: Optional[float] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run bit-exact O(|V|) factorized full-history BM25 search over Merkle-DAG trajectories."""
        body: Dict[str, Any] = {"query": query, "top_k": top_k}
        if k1 is not None:
            body["k1"] = k1
        if b is not None:
            body["b"] = b
        if tenant is not None:
            body["tenant"] = tenant
        return self._req("POST", "/api/v1/merkle/bm25", body)

    def discover_causal_forks(
        self,
        *,
        min_support: int = 5,
        top_k: int = 20,
        min_failure_lift: Optional[float] = None,
        min_chi2: Optional[float] = None,
        only_positive_lift: Optional[bool] = None,
        require_multi_child_fork: Optional[bool] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Discover root-cause failure forks in O(|V|) (lift, relative risk, chi2, MI bits, wasted USD)."""
        body: Dict[str, Any] = {"min_support": min_support, "top_k": top_k}
        if min_failure_lift is not None:
            body["min_failure_lift"] = min_failure_lift
        if min_chi2 is not None:
            body["min_chi2"] = min_chi2
        if only_positive_lift is not None:
            body["only_positive_lift"] = only_positive_lift
        if require_multi_child_fork is not None:
            body["require_multi_child_fork"] = require_multi_child_fork
        if tenant is not None:
            body["tenant"] = tenant
        return self._req("POST", "/api/v1/merkle/causal-forks", body)

    def simulate_kv_routing(
        self,
        *,
        replicas: int = 8,
        input_usd_per_1m: float = 3.0,
        cached_input_usd_per_1m: float = 0.30,
        strip_dynamic_root_prefix: bool = True,
        max_context_turns: Optional[int] = None,
        max_load_imbalance: Optional[float] = None,
        monthly_scale_factor: Optional[float] = None,
        tenant: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Simulate counterfactual KV-cache prefix refactoring and R-replica GPU prefix-affinity routing."""
        body: Dict[str, Any] = {
            "replicas": replicas,
            "input_usd_per_1m": input_usd_per_1m,
            "cached_input_usd_per_1m": cached_input_usd_per_1m,
            "strip_dynamic_root_prefix": strip_dynamic_root_prefix,
        }
        if max_context_turns is not None:
            body["max_context_turns"] = max_context_turns
        if max_load_imbalance is not None:
            body["max_load_imbalance"] = max_load_imbalance
        if monthly_scale_factor is not None:
            body["monthly_scale_factor"] = monthly_scale_factor
        if tenant is not None:
            body["tenant"] = tenant
        return self._req("POST", "/api/v1/merkle/simulate-kv", body)

    def analyze_cohort_retention(
        self,
        table: str,
        entity_col: str,
        bucket_col: str,
        *,
        where: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute bit-sliced 64-bucket cohort retention matrix over spans or any custom table."""
        body: Dict[str, Any] = {
            "table": table,
            "entity_col": entity_col,
            "bucket_col": bucket_col,
        }
        if where is not None:
            body["where"] = where
        return self._req("POST", "/api/v1/analytics/cohort-retention", body)

    def analyze_drift(
        self,
        table: str,
        value_col: str,
        split_col: str,
        baseline: str,
        current: str,
        *,
        bins: int = 20,
        where: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute exact distribution drift (PSI, JSD in bits, symmetric KL, KS statistic) between cohorts."""
        body: Dict[str, Any] = {
            "table": table,
            "value_col": value_col,
            "split_col": split_col,
            "baseline": baseline,
            "current": current,
            "bins": bins,
        }
        if where is not None:
            body["where"] = where
        return self._req("POST", "/api/v1/analytics/drift", body)

    def detect_changepoints(
        self,
        table: str,
        value_col: str,
        *,
        order_by: Optional[str] = None,
        drift_k: float = 0.5,
        threshold_h: float = 5.0,
        mad_window: Optional[int] = None,
        mad_z: Optional[float] = None,
        where: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Detect two-sided CUSUM changepoints and optional rolling MAD anomalies over a table column."""
        body: Dict[str, Any] = {
            "table": table,
            "value_col": value_col,
            "drift_k": drift_k,
            "threshold_h": threshold_h,
        }
        if order_by is not None:
            body["order_by"] = order_by
        if mad_window is not None:
            body["mad_window"] = mad_window
        if mad_z is not None:
            body["mad_z"] = mad_z
        if where is not None:
            body["where"] = where
        if limit is not None:
            body["limit"] = limit
        return self._req("POST", "/api/v1/analytics/changepoints", body)

    def analyze_correlation(
        self,
        table: str,
        columns: List[str],
        *,
        where: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute SIMD KxK Pearson correlation matrix and pairwise OLS regression across 2..=32 columns."""
        body: Dict[str, Any] = {
            "table": table,
            "columns": list(columns),
        }
        if where is not None:
            body["where"] = where
        return self._req("POST", "/api/v1/analytics/correlation", body)

    # ── v1.9.0 Compaction DAG, Post-Quantum Proofs, CoW Branching, Alerts, Robotics & DLPack ──

    def record_compaction(
        self,
        edge: Dict[str, Any],
        *,
        trace_head: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Durably record a CompactionEdge (and optional Merkle trace head) for lossless rehydration."""
        body: Dict[str, Any] = {"edge": dict(edge)}
        if trace_head is not None:
            body["trace_head"] = trace_head
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/compaction/record", body)

    def rehydrate_trajectory(
        self,
        trace_id: str,
        *,
        mode: str = "exact_llm",
        turn: Optional[int] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Iteratively rehydrate a trajectory in 'exact_llm', 'full_lossless', or 'at_turn' mode."""
        body: Dict[str, Any] = {"trace_id": trace_id, "mode": mode}
        if turn is not None:
            body["turn"] = int(turn)
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/compaction/rehydrate", body)

    def analyze_compaction(
        self,
        trace_id: str,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Analyze compaction ratios, cumulative tokens saved, entity recall, and KV-cache cliffs."""
        body: Dict[str, Any] = {"trace_id": trace_id}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/compaction/analyze", body)

    def prove_trace(
        self,
        trace_id: str,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Generate a signed binary BLAKE3 Merkle inclusion proof over sealed traces for a tenant."""
        body: Dict[str, Any] = {"trace_id": trace_id}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/security/prove/trace", body)

    def prove_erasure(self, key_name: str) -> Dict[str, Any]:
        """Issue a signed GDPR/HIPAA cryptographic erasure receipt for a shredded KMS key (SUPERUSER)."""
        return self._req("POST", "/api/v1/security/prove/erasure", {"key_name": key_name})

    def verify_proof(self, proof: Union[Dict[str, Any], str]) -> Dict[str, Any]:
        """Verify a TraceInclusionProof or CryptoErasureProof receipt against server attestation."""
        body: Dict[str, Any] = (
            {"proof_json": proof} if isinstance(proof, str) else {"proof": proof}
        )
        return self._req("POST", "/api/v1/security/verify-proof", body)

    def create_branch(
        self,
        name: str,
        *,
        parent: Optional[str] = None,
        description: str = "",
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a zero-copy copy-on-write data branch pinning current immutable segments."""
        body: Dict[str, Any] = {"name": name, "description": description}
        if parent is not None:
            body["parent"] = parent
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/branches", body)

    def list_branches(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """List active copy-on-write data branches (strictly tenant-scoped)."""
        qs = (
            f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
            if tenant_id is not None
            else ""
        )
        return self._req("GET", f"/api/v1/branches{qs}")

    def diff_branches(
        self,
        base: str,
        target: str,
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute structural span and eval metric diffs between two CoW branches."""
        body: Dict[str, Any] = {"base": base, "target": target}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/branches/diff", body)

    def merge_branch(
        self,
        source: str,
        target: str,
        *,
        policy: str = "fail",
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Atomically 3-way merge source branch into target branch under conflict policy."""
        body: Dict[str, Any] = {"source": source, "target": target, "policy": policy}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/branches/merge", body)

    def drop_branch(
        self,
        name: str,
        *,
        tenant_id: Optional[str] = None,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Drop a CoW branch and release its segment GC pins (supports slash names like exp/grpo-v4)."""
        body: Dict[str, Any] = {"name": name, "if_exists": bool(if_exists)}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/branches/drop", body)

    def create_continuous_alert(
        self,
        name: str,
        condition: Union[str, Dict[str, Any]],
        *,
        metric: str = "latency_ms",
        threshold: float = 0.0,
        severity: str = "WARNING",
        cooldown_ms: int = 0,
        webhook_url: Optional[str] = None,
        sink: Optional[Dict[str, Any]] = None,
        tenant_id: Optional[str] = None,
        enabled: bool = True,
        if_not_exists: bool = False,
    ) -> Dict[str, Any]:
        """Register a sub-millisecond streaming continuous alert rule (SSRF-validated)."""
        body: Dict[str, Any] = {
            "name": name,
            "metric": metric,
            "condition": condition,
            "threshold": threshold,
            "severity": severity,
            "cooldown_ms": int(cooldown_ms),
            "enabled": bool(enabled),
            "if_not_exists": bool(if_not_exists),
        }
        if webhook_url is not None:
            body["webhook_url"] = webhook_url
        if sink is not None:
            body["sink"] = sink
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/alerts", body)

    def list_continuous_alerts(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """List registered streaming continuous alert rules (tenant-scoped)."""
        qs = (
            f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
            if tenant_id is not None
            else ""
        )
        return self._req("GET", f"/api/v1/alerts{qs}")

    def drop_continuous_alert(
        self,
        name: str,
        *,
        tenant_id: Optional[str] = None,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Drop a registered streaming continuous alert rule."""
        body: Dict[str, Any] = {"name": name, "if_exists": bool(if_exists)}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/alerts/drop", body)

    def alert_history(
        self,
        *,
        limit: int = 100,
        since_seq: int = 0,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetch bounded fired continuous alert history (tenant-scoped)."""
        params = [f"limit={int(limit)}"]
        if since_seq > 0:
            params.append(f"since_seq={int(since_seq)}")
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        return self._req("GET", "/api/v1/alerts/history?" + "&".join(params))

    def stream_alerts(
        self,
        *,
        limit: int = 100,
        since_seq: int = 0,
        tenant_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Poll tenant-scoped SSE alert frames from `/api/v1/alerts/stream` and decode JSON payloads."""
        params = [f"limit={int(limit)}"]
        if since_seq > 0:
            params.append(f"since_seq={int(since_seq)}")
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        raw = self._req_bytes("GET", "/api/v1/alerts/stream?" + "&".join(params))
        events: List[Dict[str, Any]] = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            if line.startswith("data: "):
                payload = line[6:].strip()
                if payload:
                    events.append(json.loads(payload))
        return events

    def ingest_mcap(
        self,
        mcap_bytes: bytes,
        *,
        master_channel: Optional[str] = None,
        max_skew_ns: int = 50_000_000,
        tenant_id: Optional[str] = None,
        raw: bool = False,
    ) -> Dict[str, Any]:
        """Ingest a native MCAP v0 robotics/autonomy recording with multi-sensor ASOF synchronization."""
        if raw:
            params = [f"max_skew_ns={int(max_skew_ns)}"]
            if master_channel is not None:
                params.append(f"master_channel={urllib.parse.quote(master_channel, safe='')}")
            if tenant_id is not None:
                params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
            return self._req(
                "POST",
                "/api/v1/robotics/mcap?" + "&".join(params),
                bytes(mcap_bytes),
                content_type="application/octet-stream",
            )
        body: Dict[str, Any] = {
            "mcap_base64": base64.b64encode(bytes(mcap_bytes)).decode("ascii"),
            "max_skew_ns": int(max_skew_ns),
        }
        if master_channel is not None:
            body["master_channel"] = master_channel
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/robotics/mcap", body)

    def mine_scenarios(
        self,
        *,
        ttc_below: Optional[float] = None,
        disengagement: bool = False,
        hard_brake_g: Optional[float] = None,
        steering_torque_spike: Optional[float] = None,
        voice_barge_in_latency_above_ms: Optional[float] = None,
        predicates: Optional[List[Dict[str, Any]]] = None,
        match_mode: str = "any",
        spatial: Optional[Dict[str, Any]] = None,
        embedding: Optional[Dict[str, Any]] = None,
        pre_window_ms: int = 5_000,
        post_window_ms: int = 5_000,
        limit: Optional[int] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run parallel hard-scenario mining over robotics, autonomous driving, and voice episodes."""
        body: Dict[str, Any] = {
            "match_mode": match_mode,
            "pre_window_ms": int(pre_window_ms),
            "post_window_ms": int(post_window_ms),
        }
        if ttc_below is not None:
            body["ttc_below"] = float(ttc_below)
        if disengagement:
            body["disengagement"] = True
        if hard_brake_g is not None:
            body["hard_brake_g"] = float(hard_brake_g)
        if steering_torque_spike is not None:
            body["steering_torque_spike"] = float(steering_torque_spike)
        if voice_barge_in_latency_above_ms is not None:
            body["voice_barge_in_latency_above_ms"] = float(voice_barge_in_latency_above_ms)
        if predicates is not None:
            body["predicates"] = list(predicates)
        if spatial is not None:
            body["spatial"] = spatial
        if embedding is not None:
            body["embedding"] = embedding
        if limit is not None:
            body["limit"] = int(limit)
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/robotics/scenarios/mine", body)

    def deploy_flight_trigger_policy(
        self,
        policy_id: str,
        rules: List[Dict[str, Any]],
        *,
        version: int = 1,
        policy_hash: Optional[str] = None,
        fleet_signature: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Validate and deploy/upgrade a fleet-wide edge flight-recorder TriggerPolicy."""
        body: Dict[str, Any] = {
            "policy_id": policy_id,
            "version": int(version),
            "rules": list(rules),
        }
        if policy_hash is not None:
            body["policy_hash"] = policy_hash
        if fleet_signature is not None:
            body["fleet_signature"] = fleet_signature
        return self._req("POST", "/api/v1/robotics/flight-recorder/policy", body)

    def list_flight_trigger_policies(self) -> Dict[str, Any]:
        """List all deployed fleet-wide edge flight-recorder TriggerPolicy entries."""
        return self._req("GET", "/api/v1/robotics/flight-recorder/policies")

    def export_rlvr_dlpack_shm(
        self,
        ring_path: str,
        *,
        tenant_id: Optional[str] = None,
        rank: int = 0,
        world_size: int = 1,
        batch_size: int = 32,
        seed: int = 42,
    ) -> Dict[str, Any]:
        """Export tenant-isolated RLVR rollouts into a zero-copy DLPack ShmTensorRing (admin/superuser)."""
        body: Dict[str, Any] = {
            "ring_path": ring_path,
            "rank": int(rank),
            "world_size": int(world_size),
            "batch_size": int(batch_size),
            "seed": int(seed),
        }
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/training/dlpack/export", body)

    # ── v1.10.0 Post-Quantum Attestation, Multi-Cam Video GOP, 4D Spatial, Live PER/GRPO & Iceberg v2 Refs ──

    def get_attestation_public_key(self) -> Dict[str, Any]:
        """Fetch the cluster's Hybrid PQ (ML-DSA-65 + Ed25519) verifying key & optional TEE quote bundle."""
        return self._req("GET", "/api/v1/security/attestation-key")

    def ingest_video_track(
        self,
        track_id: str,
        camera_name: str,
        raw_bytes_or_b64: Union[bytes, bytearray, str],
        *,
        rig_id: Optional[str] = None,
        codec: str = "h264",
        frame_timestamps_ns: Optional[List[int]] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest and GOP-index an H.264/H.265/AV1 elementary video stream (single track or multi-cam rig)."""
        raw_b64 = (
            base64.b64encode(bytes(raw_bytes_or_b64)).decode("ascii")
            if isinstance(raw_bytes_or_b64, (bytes, bytearray))
            else str(raw_bytes_or_b64)
        )
        body: Dict[str, Any] = {
            "track_id": track_id,
            "camera_name": camera_name,
            "codec": codec,
            "raw_b64": raw_b64,
        }
        if rig_id is not None:
            body["rig_id"] = rig_id
        if frame_timestamps_ns is not None:
            body["frame_timestamps_ns"] = [int(t) for t in frame_timestamps_ns]
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/robotics/video/ingest", body)

    def slice_video(
        self,
        track_or_rig: str,
        start_ns: int,
        end_ns: int,
        *,
        format: str = "mp4",
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Extract a zero-transcode keyframe-aligned GOP clip ('mp4' or 'annexb') for a track_id or rig_id."""
        body: Dict[str, Any] = {
            "track_or_rig": track_or_rig,
            "start_ns": int(start_ns),
            "end_ns": int(end_ns),
            "format": format,
        }
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/robotics/video/slice", body)

    def ingest_spatial_4d(
        self,
        entries: List[Dict[str, Any]],
        *,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest 4D spatio-temporal ego-pose / 3D perception bounding-box entries into the 4D Morton index."""
        body: Dict[str, Any] = {"entries": list(entries)}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/robotics/spatial/ingest", body)

    def query_spatial_4d(
        self,
        *,
        lat: Optional[float] = None,
        lon: Optional[float] = None,
        radius_m: Optional[float] = None,
        min_xyz: Optional[List[float]] = None,
        max_xyz: Optional[List[float]] = None,
        t_start_ns: int = 0,
        t_end_ns: Optional[int] = None,
        limit: int = 100,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Query the 4D Morton index in WGS-84 radius mode (lat, lon, radius_m) or 3D bbox mode (min_xyz, max_xyz)."""
        body: Dict[str, Any] = {
            "t_start_ns": int(t_start_ns),
            "limit": int(limit),
        }
        if t_end_ns is not None:
            body["t_end_ns"] = int(t_end_ns)
        if lat is not None:
            body["lat"] = float(lat)
        if lon is not None:
            body["lon"] = float(lon)
        if radius_m is not None:
            body["radius_m"] = float(radius_m)
        if min_xyz is not None:
            body["min_xyz"] = [float(v) for v in min_xyz]
        if max_xyz is not None:
            body["max_xyz"] = [float(v) for v in max_xyz]
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/robotics/spatial/query", body)

    def update_training_priorities(
        self,
        updates: Optional[List[Any]] = None,
        *,
        sample_ids: Optional[List[Union[str, int]]] = None,
        priorities: Optional[List[float]] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Atomically update (or insert) sample priorities in the tenant's live O(log N) PER SumTree."""
        body: Dict[str, Any] = {}
        if updates is not None:
            norm: List[Dict[str, Any]] = []
            for item in updates:
                if isinstance(item, dict):
                    norm.append(
                        {"sample_id": item["sample_id"], "priority": float(item["priority"])}
                    )
                else:
                    sid, prio = item
                    norm.append({"sample_id": sid, "priority": float(prio)})
            body["updates"] = norm
        else:
            if sample_ids is None or priorities is None:
                raise ValueError("provide either 'updates' or both 'sample_ids' and 'priorities'")
            body["sample_ids"] = list(sample_ids)
            body["priorities"] = [float(p) for p in priorities]
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/training/per/priorities", body)

    def sample_per_batch(
        self,
        batch_size: int = 32,
        *,
        beta: float = 0.4,
        seed: int = 42,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Draw a stratified O(B log N) PER batch with exact normalized importance-sampling weights."""
        body: Dict[str, Any] = {
            "batch_size": int(batch_size),
            "beta": float(beta),
            "seed": int(seed),
        }
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/training/per/sample", body)

    def stream_grpo_batches(
        self,
        *,
        rank: int = 0,
        world_size: int = 1,
        batch_size: int = 4,
        epoch: int = 0,
        seed: int = 42,
        min_group_size: int = 2,
        min_policy_version: int = 0,
        skip_zero_variance: bool = True,
        cursor_token: Optional[str] = None,
        format: str = "json",
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Stream live advantage-normalized GRPO micro-batches in JSON or binary TDBDL1 wire format.

        - `format="json"` (default): returns `{batch_count, cursor_token, batches, tdbdl1_b64, ...}`.
        - `format="tdbdl1"`: returns `{format: "tdbdl1", data: bytes, cursor_token: str | None, batch_count: int}`.
        """
        fmt = (format or "json").strip().lower()
        body: Dict[str, Any] = {
            "rank": int(rank),
            "world_size": int(world_size),
            "batch_size": int(batch_size),
            "epoch": int(epoch),
            "seed": int(seed),
            "min_group_size": int(min_group_size),
            "min_policy_version": int(min_policy_version),
            "skip_zero_variance": bool(skip_zero_variance),
            "format": fmt,
        }
        if cursor_token is not None:
            body["cursor_token"] = cursor_token
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        if fmt in ("tdbdl1", "binary", "dlpack"):
            _st, hdrs, raw = self._request_raw("POST", "/api/v1/training/grpo/stream", body)
            bc_raw = hdrs.get("x-trajectdb-batch-count", "0")
            try:
                bc = int(bc_raw)
            except ValueError:
                bc = 0
            return {
                "format": "tdbdl1",
                "data": raw,
                "cursor_token": hdrs.get("x-trajectdb-cursor"),
                "batch_count": bc,
            }
        return self._req("POST", "/api/v1/training/grpo/stream", body)

    def training_stream_stats(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Fetch live PER SumTree and distributed GRPO sampler telemetry for the caller's tenant."""
        path = "/api/v1/training/stream/stats"
        if tenant_id is not None:
            path += f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
        return self._req("GET", path)

    def iceberg_set_ref(
        self,
        namespace: str,
        table: str,
        ref_name: str,
        snapshot_id: int,
        *,
        ref_type: str = "branch",
        min_snapshots_to_keep: Optional[int] = None,
        max_ref_age_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Create or update an Apache Iceberg v2 snapshot ref ('branch' or 'tag') on (namespace, table)."""
        ns_enc = _encode_path_segment(namespace, "namespace")
        tbl_enc = _encode_path_segment(table, "table")
        body: Dict[str, Any] = {
            "ref_name": ref_name,
            "ref_type": ref_type,
            "snapshot_id": int(snapshot_id),
        }
        if min_snapshots_to_keep is not None:
            body["min_snapshots_to_keep"] = int(min_snapshots_to_keep)
        if max_ref_age_ms is not None:
            body["max_ref_age_ms"] = int(max_ref_age_ms)
        return self._req("POST", f"/api/v1/iceberg/v1/namespaces/{ns_enc}/tables/{tbl_enc}/refs", body)

    def iceberg_remove_ref(
        self,
        namespace: str,
        table: str,
        ref_name: str,
    ) -> Dict[str, Any]:
        """Remove a non-'main' Apache Iceberg v2 snapshot ref (supports slash-bearing names like 'exp/v2')."""
        ns_enc = _encode_path_segment(namespace, "namespace")
        tbl_enc = _encode_path_segment(table, "table")
        ref_enc = urllib.parse.quote(ref_name, safe="")
        return self._req(
            "DELETE",
            f"/api/v1/iceberg/v1/namespaces/{ns_enc}/tables/{tbl_enc}/refs?ref={ref_enc}",
        )

    # ── v1.11.0 Compliance POST, Incremental Rollup MVs, Streaming Sources & CDC Sinks, Geo-Residency & External Lakehouse ──

    def verify_compliance(self) -> Dict[str, Any]:
        """Run 11-engine FIPS 140-3 style Crypto POST and fetch the Hybrid PQ signed ComplianceEvidenceBundle (SUPERUSER)."""
        return self._req("GET", "/api/v1/security/compliance-report")

    def create_rollup_view(
        self,
        name: str,
        *,
        bucket_secs: Optional[int] = None,
        time_bucket_ns: Optional[int] = None,
        group_by: Optional[List[str]] = None,
        metrics: Optional[List[Any]] = None,
        where_filters: Optional[List[Dict[str, Any]]] = None,
        max_groups: Optional[int] = None,
        tenant_id: Optional[str] = None,
        if_not_exists: bool = False,
    ) -> Dict[str, Any]:
        """Create an incremental rollup materialized view (COUNT/SUM/MIN/MAX/AVG/DDSketch/HLL)."""
        if bucket_secs is None and time_bucket_ns is None:
            raise ValueError("provide either 'bucket_secs' or 'time_bucket_ns'")
        body: Dict[str, Any] = {
            "name": name,
            "group_by": list(group_by or []),
            "metrics": list(metrics or ["COUNT"]),
            "if_not_exists": bool(if_not_exists),
        }
        if bucket_secs is not None:
            body["bucket_secs"] = int(bucket_secs)
        if time_bucket_ns is not None:
            body["time_bucket_ns"] = int(time_bucket_ns)
        if where_filters is not None:
            body["where_filters"] = list(where_filters)
        if max_groups is not None:
            body["max_groups"] = int(max_groups)
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/streaming/rollups", body)

    def list_rollup_views(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """List incremental rollup materialized views visible to the caller's tenant scope."""
        path = "/api/v1/streaming/rollups"
        if tenant_id is not None:
            path += f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
        return self._req("GET", path)

    def query_rollup_view(
        self,
        name: str,
        *,
        start_ns: Optional[int] = None,
        end_ns: Optional[int] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Query an incremental rollup materialized view over an optional [start_ns, end_ns] range."""
        name_enc = _encode_path_segment(name, "rollup view name")
        params: List[str] = []
        if start_ns is not None:
            params.append(f"start_ns={int(start_ns)}")
        if end_ns is not None:
            params.append(f"end_ns={int(end_ns)}")
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        qs = f"?{'&'.join(params)}" if params else ""
        return self._req("GET", f"/api/v1/streaming/rollups/{name_enc}/query{qs}")

    def drop_rollup_view(
        self,
        name: str,
        *,
        tenant_id: Optional[str] = None,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Drop an incremental rollup materialized view."""
        name_enc = _encode_path_segment(name, "rollup view name")
        params: List[str] = []
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        if if_exists:
            params.append("if_exists=true")
        qs = f"?{'&'.join(params)}" if params else ""
        return self._req("DELETE", f"/api/v1/streaming/rollups/{name_enc}{qs}")

    def list_stream_sources(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """List registered Kafka/NATS JetStream ingestion sources (strictly secret-redacted; ADMIN)."""
        path = "/api/v1/streaming/sources"
        if tenant_id is not None:
            path += f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
        return self._req("GET", path)

    def register_stream_source(
        self,
        source_id: str,
        kind: Dict[str, Any],
        *,
        tenant_id: str = "",
        org_id: Optional[str] = None,
        payload_format: str = "auto",
        enabled: bool = True,
    ) -> Dict[str, Any]:
        """Register a Kafka/Redpanda or NATS JetStream ingestion source (ADMIN; response secret-redacted)."""
        body: Dict[str, Any] = {
            "source_id": source_id,
            "kind": dict(kind),
            "payload_format": payload_format,
            "enabled": bool(enabled),
        }
        if tenant_id:
            body["tenant_id"] = tenant_id
        if org_id is not None:
            body["org_id"] = org_id
        return self._req("POST", "/api/v1/streaming/sources", body)

    def drop_stream_source(
        self,
        source_id: str,
        *,
        tenant_id: Optional[str] = None,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Drop a registered stream ingestion source (SUPERUSER)."""
        id_enc = _encode_path_segment(source_id, "source_id")
        params: List[str] = []
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        if if_exists:
            params.append("if_exists=true")
        qs = f"?{'&'.join(params)}" if params else ""
        return self._req("DELETE", f"/api/v1/streaming/sources/{id_enc}{qs}")

    def list_cdc_sinks(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """List registered outbound CDC sinks (strictly secret-redacted; ADMIN)."""
        path = "/api/v1/streaming/cdc-sinks"
        if tenant_id is not None:
            path += f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
        return self._req("GET", path)

    def register_cdc_sink(
        self,
        sink_id: str,
        target: Dict[str, Any],
        *,
        tenant_id: str = "",
        batch_size: int = 100,
        enabled: bool = True,
    ) -> Dict[str, Any]:
        """Register an outbound CDC sink (webhook / kafka_produce / nats_publish; ADMIN; secret-redacted)."""
        body: Dict[str, Any] = {
            "sink_id": sink_id,
            "target": dict(target),
            "batch_size": int(batch_size),
            "enabled": bool(enabled),
        }
        if tenant_id:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/streaming/cdc-sinks", body)

    def drop_cdc_sink(
        self,
        sink_id: str,
        *,
        tenant_id: Optional[str] = None,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Drop a registered outbound CDC sink (SUPERUSER)."""
        id_enc = _encode_path_segment(sink_id, "sink_id")
        params: List[str] = []
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        if if_exists:
            params.append("if_exists=true")
        qs = f"?{'&'.join(params)}" if params else ""
        return self._req("DELETE", f"/api/v1/streaming/cdc-sinks/{id_enc}{qs}")

    def cdc_sink_stats(self) -> Dict[str, Any]:
        """Fetch aggregate outbound CDC sink delivery & DLQ telemetry (strictly secret-redacted; ADMIN)."""
        return self._req("GET", "/api/v1/streaming/cdc-sinks/stats")

    def set_geo_residency_policy(
        self,
        tenant_id: str,
        home_region: str,
        *,
        mode: Optional[str] = None,
        allowed_regions: Optional[List[str]] = None,
        replica_regions: Optional[List[str]] = None,
        compliance_tags: Optional[List[str]] = None,
        require_tls: bool = False,
    ) -> Dict[str, Any]:
        """Upsert a tenant cross-region geo-residency policy (SUPERUSER)."""
        body: Dict[str, Any] = {
            "tenant_id": tenant_id,
            "home_region": home_region,
            "require_tls": bool(require_tls),
        }
        if mode is not None:
            body["mode"] = mode
        if allowed_regions is not None:
            body["allowed_regions"] = list(allowed_regions)
        if replica_regions is not None:
            body["replica_regions"] = list(replica_regions)
        if compliance_tags is not None:
            body["compliance_tags"] = list(compliance_tags)
        return self._req("POST", "/api/v1/cluster/geo/policies", body)

    def list_geo_residency_policies(self) -> Dict[str, Any]:
        """List all registered tenant geo-residency policies (ADMIN)."""
        return self._req("GET", "/api/v1/cluster/geo/policies")

    def delete_geo_residency_policy(
        self,
        tenant_id: str,
        *,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Delete a tenant's geo-residency policy (SUPERUSER)."""
        t_enc = _encode_path_segment(tenant_id, "tenant_id")
        qs = "?if_exists=true" if if_exists else ""
        return self._req("DELETE", f"/api/v1/cluster/geo/policies/{t_enc}{qs}")

    def geo_replication_status(self) -> Dict[str, Any]:
        """Fetch live cross-region geo-residency & WAN replication status telemetry (ADMIN)."""
        return self._req("GET", "/api/v1/cluster/geo/status")

    def create_external_table(
        self,
        name: str,
        format: str,
        location: str,
        *,
        tenant_id: Optional[str] = None,
        if_not_exists: bool = False,
        properties: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Register a Zero-ETL external Parquet or Apache Iceberg v2 lakehouse table (ADMIN)."""
        body: Dict[str, Any] = {
            "name": name,
            "format": format,
            "location": location,
            "if_not_exists": bool(if_not_exists),
        }
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        if properties is not None:
            body["properties"] = dict(properties)
        return self._req("POST", "/api/v1/lake/external-tables", body)

    def list_external_tables(self, *, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """List registered external Parquet/Iceberg v2 tables visible to the caller's tenant scope."""
        path = "/api/v1/lake/external-tables"
        if tenant_id is not None:
            path += f"?tenant_id={urllib.parse.quote(tenant_id, safe='')}"
        return self._req("GET", path)

    def query_external_lake(
        self,
        *,
        table_name: Optional[str] = None,
        format: Optional[str] = None,
        location: Optional[str] = None,
        projection: Optional[List[str]] = None,
        limit: Optional[int] = None,
        time_travel: Optional[Dict[str, Any]] = None,
        snapshot_id: Optional[int] = None,
        ref_name: Optional[str] = None,
        as_of_timestamp_ms: Optional[int] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run a Zero-ETL scan on a registered external table (tenant-isolated) or raw URI (ADMIN)."""
        body: Dict[str, Any] = {}
        if table_name is not None:
            body["table_name"] = table_name
        if format is not None:
            body["format"] = format
        if location is not None:
            body["location"] = location
        if projection is not None:
            body["projection"] = list(projection)
        if limit is not None:
            body["limit"] = int(limit)
        if time_travel is not None:
            body["time_travel"] = dict(time_travel)
        else:
            tt: Dict[str, Any] = {}
            if snapshot_id is not None:
                tt["snapshot_id"] = int(snapshot_id)
            if ref_name is not None:
                tt["ref_name"] = ref_name
            if as_of_timestamp_ms is not None:
                tt["as_of_timestamp_ms"] = int(as_of_timestamp_ms)
            if tt:
                body["time_travel"] = tt
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        return self._req("POST", "/api/v1/lake/query", body)

    def drop_external_table(
        self,
        name: str,
        *,
        tenant_id: Optional[str] = None,
        if_exists: bool = False,
    ) -> Dict[str, Any]:
        """Drop a registered external lakehouse table from the catalog without touching data files (SUPERUSER)."""
        name_enc = _encode_path_segment(name, "external table name")
        params: List[str] = []
        if tenant_id is not None:
            params.append(f"tenant_id={urllib.parse.quote(tenant_id, safe='')}")
        if if_exists:
            params.append("if_exists=true")
        qs = f"?{'&'.join(params)}" if params else ""
        return self._req("DELETE", f"/api/v1/lake/external-tables/{name_enc}{qs}")

    # ── Safe Context-Manager & Decorator Instrumentation ────────────────────────────────

    @contextlib.contextmanager
    def span(
        self,
        name: str,
        kind: str = "CUSTOM",
        *,
        agent_name: str = "",
        model: str = "",
        tool_name: str = "",
        experiment_id: str = "",
        dataset_item_id: str = "",
        input_messages: Optional[List[Dict[str, Any]]] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ):
        """Record a span and export it when the ``with`` block exits.

        ``input_messages`` is copied when the ``with`` block starts (in both
        sync and batch modes), so mutating or appending to the caller's list
        inside or after the block does not alter the recorded prompt. Store the
        model answer in ``sp["output_text"]``, and assign
        ``sp["input_messages"] = ...`` inside the block to replace the prompt.
        """
        messages = _snapshot(input_messages) if input_messages else None
        existing_tid = _current_trace_id.get()
        is_root_trace = not existing_tid
        tid = existing_tid or new_trace_id()
        parent = _current_span_id.get()
        sid = new_span_id()
        step_tok: Optional[contextvars.Token[int]] = None
        if is_root_trace:
            step = 0
            step_tok = _current_step.set(1)
        else:
            step = _current_step.get()
            _current_step.set(step + 1)
        t_tok = _current_trace_id.set(tid)
        s_tok = _current_span_id.set(sid)

        rec: Dict[str, Any] = {
            "trace_id": tid,
            "span_id": sid,
            "name": name,
            "kind": kind,
            "agent_name": agent_name,
            "model": model,
            "tool_name": tool_name,
            "experiment_id": experiment_id,
            "dataset_item_id": dataset_item_id,
            "step_index": step,
            "start_ns": time.time_ns(),
            "status": "OK",
        }
        if parent:
            rec["parent_span_id"] = parent
        if messages is not None:
            rec["input_messages"] = messages
        if attributes:
            rec["attributes"] = dict(attributes)

        try:
            yield rec
        except Exception as exc:
            rec["status"] = "ERROR"
            rec["status_message"] = str(exc)
            raise
        finally:
            rec["end_ns"] = time.time_ns()
            try:
                proc = self.batch_processor or getattr(self, "_closed_batch_processor", None)
                if proc is not None:
                    enqueued = proc.enqueue(rec)
                    if not enqueued:
                        logger.warning(
                            "TrajectDB span '%s' dropped (batch queue full or processor closed)",
                            name,
                        )
                else:
                    self.ingest_span(rec)
            except Exception as export_exc:
                # Telemetry export MUST NEVER mask or replace application exceptions!
                self._sync_failed_spans += 1
                logger.warning("TrajectDB span export failed for '%s': %s", name, export_exc)
                if self._on_export_error is not None:
                    try:
                        self._on_export_error([rec], export_exc)
                    except Exception as cb_exc:
                        logger.warning("TrajectDB on_export_error callback error: %s", cb_exc)
            finally:
                _current_trace_id.reset(t_tok)
                _current_span_id.reset(s_tok)
                if step_tok is not None:
                    _current_step.reset(step_tok)

    def trace_agent(self, agent_name: str, experiment_id: str = ""):
        def decorator(fn: Callable):
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                with self.span(
                    f"invoke_agent {agent_name}",
                    kind="AGENT",
                    agent_name=agent_name,
                    experiment_id=experiment_id,
                ) as sp:
                    res = fn(*args, **kwargs)
                    sp["output_text"] = str(res)
                    return res

            return wrapper

        return decorator

    def trace_tool(self, tool_name: str):
        def decorator(fn: Callable):
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                with self.span(f"execute_tool {tool_name}", kind="TOOL", tool_name=tool_name) as sp:
                    sp["tool_args"] = json.dumps({"args": list(args), "kwargs": kwargs}, default=str)
                    res = fn(*args, **kwargs)
                    sp["tool_result"] = str(res)
                    return res

            return wrapper

        return decorator


class ReplayCassettePlayer:
    """Deterministic tool playback context loaded from `client.create_replay_plan(...)`."""

    def __init__(self, replay_plan: Dict[str, Any]):
        self.plan = replay_plan
        self.cassettes = list(replay_plan.get("remaining_cassettes", []))
        self.cursor = 0

    def play_tool(self, tool_name: str) -> str:
        for i in range(self.cursor, len(self.cassettes)):
            if self.cassettes[i].get("tool_name") == tool_name:
                self.cursor = i + 1
                return self.cassettes[i].get("result", "")
        raise KeyError(f"No recorded cassette remaining for tool '{tool_name}'")


def _skip_sql_comment(sql: str, i: int) -> int:
    """Return the index just past a `-- ...` line comment or `/* ... */` block comment that
    starts at `i`, or `i` itself when no comment starts there."""
    n = len(sql)
    if sql.startswith("--", i):
        end = sql.find("\n", i)
        return n if end < 0 else end + 1
    if sql.startswith("/*", i):
        end = sql.find("*/", i + 2)
        return n if end < 0 else end + 2
    return i


def _has_top_level_keyword(sql: str, keyword: str) -> bool:
    """Detect top-level SQL clause keyword while ignoring string literals, quoted identifiers,
    SQL comments (`-- ...` and `/* ... */`), and nested parens."""
    in_single = False
    in_double = False
    in_backtick = False
    depth = 0
    upper = sql.upper()
    kw = keyword.upper()
    kw_len = len(kw)
    i = 0
    n = len(upper)
    while i < n:
        ch = upper[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and upper[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == '"':
                if i + 1 < n and upper[i + 1] == '"':
                    i += 2
                    continue
                in_double = False
            i += 1
            continue
        if in_backtick:
            if ch == "`":
                if i + 1 < n and upper[i + 1] == "`":
                    i += 2
                    continue
                in_backtick = False
            i += 1
            continue
        skipped = _skip_sql_comment(upper, i)
        if skipped != i:
            i = skipped
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "`":
            in_backtick = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and upper[i : i + kw_len] == kw:
            before_ok = i == 0 or not (upper[i - 1].isalnum() or upper[i - 1] == "_")
            after_ok = i + kw_len == n or not (
                upper[i + kw_len].isalnum() or upper[i + kw_len] == "_"
            )
            if before_ok and after_ok:
                return True
        i += 1
    return False


def _find_top_level_clause(sql: str, clause: str) -> Optional[int]:
    """Find the byte/char offset of a top-level SQL keyword or multi-word clause (e.g., `ORDER BY`,
    `GROUP BY`, `WHERE`) ignoring string literals, quoted identifiers, SQL comments, and nested
    parentheses."""
    in_single = False
    in_double = False
    in_backtick = False
    depth = 0
    upper = sql.upper()
    parts = clause.upper().split()
    n = len(upper)
    i = 0
    while i < n:
        ch = upper[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and upper[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == '"':
                if i + 1 < n and upper[i + 1] == '"':
                    i += 2
                    continue
                in_double = False
            i += 1
            continue
        if in_backtick:
            if ch == "`":
                if i + 1 < n and upper[i + 1] == "`":
                    i += 2
                    continue
                in_backtick = False
            i += 1
            continue
        skipped = _skip_sql_comment(upper, i)
        if skipped != i:
            i = skipped
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "`":
            in_backtick = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            first = parts[0]
            if upper[i : i + len(first)] == first:
                before_ok = i == 0 or not (upper[i - 1].isalnum() or upper[i - 1] == "_")
                after_pos = i + len(first)
                after_ok = after_pos == n or not (
                    upper[after_pos].isalnum() or upper[after_pos] == "_"
                )
                if before_ok and after_ok:
                    if len(parts) == 1:
                        return i
                    # Match remaining words separated by whitespace and/or SQL comments
                    cur = after_pos
                    matched = True
                    for word in parts[1:]:
                        while cur < n:
                            if upper[cur].isspace():
                                cur += 1
                                continue
                            skipped_w = _skip_sql_comment(upper, cur)
                            if skipped_w != cur:
                                cur = skipped_w
                                continue
                            break
                        if upper[cur : cur + len(word)] != word:
                            matched = False
                            break
                        cur += len(word)
                        if cur < n and (upper[cur].isalnum() or upper[cur] == "_"):
                            matched = False
                            break
                    if matched:
                        return i
        i += 1
    return None


class TorchTrajectoryDataset:
    """Deterministic iterable trajectory dataset compatible with PyTorch DataLoader / Ray Data.

    For keyset pagination, SELECT every key column. The default ascending order is
    (start_ns, span_id, trace_id) so traces can reuse span IDs. Custom tables may
    supply keyset_columns in order, or a unique keyset_time_col/keyset_id_col pair.
    Use non-null integers and strings that uniquely identify rows. A duplicate key
    raises ValueError, including across a page boundary. Read a stable dataset.

    Queries with an explicit LIMIT or GROUP BY run once. With use_arrow=True and
    pyarrow installed the iterator consumes Arrow batches without adding a cursor.
    """

    def __init__(
        self,
        client: TrajectClient,
        sql: str,
        *,
        page_size: int = 1024,
        keyset_time_col: str = "start_ns",
        keyset_id_col: str = "span_id",
        keyset_columns: Optional[Sequence[str]] = None,
        use_arrow: bool = False,
        transform: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ):
        self.client = client
        self.sql = sql.strip().rstrip(";")
        self.page_size = max(1, page_size)
        self.keyset_time_col = keyset_time_col
        self.keyset_id_col = keyset_id_col
        if keyset_columns is None:
            keyset_columns = (keyset_time_col, keyset_id_col)
            if keyset_columns == ("start_ns", "span_id"):
                keyset_columns += ("trace_id",)
        if isinstance(keyset_columns, str) or not keyset_columns:
            raise ValueError("keyset_columns must be a non-empty sequence of column names")
        self.keyset_columns = tuple(keyset_columns)
        if any(
            not isinstance(col, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", col)
            for col in self.keyset_columns
        ):
            raise ValueError("keyset columns must be simple column names")
        if len({col.lower() for col in self.keyset_columns}) != len(self.keyset_columns):
            raise ValueError("keyset columns must be distinct")
        self.use_arrow = use_arrow
        self.transform = transform

    def _yield_row(self, cols: List[str], row: Any) -> Any:
        if not isinstance(row, dict) and len(set(cols)) != len(cols):
            # The server sends positional rows when a label repeats; a dict keyed by label
            # would silently keep only the last of the same-named values.
            raise ValueError(
                "query result repeats a column label; give each column a distinct alias"
            )
        item = row if isinstance(row, dict) else dict(zip(cols, row))
        return self.transform(item) if self.transform else item

    @staticmethod
    def _literal(value: Any) -> str:
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        if isinstance(value, str):
            return "'" + value.replace("'", "''") + "'"
        raise ValueError("keyset columns must contain non-null integers or strings")

    def _inject_keyset_clause(self, cursor: Optional[Tuple[Any, ...]]) -> str:
        sql = self.sql
        if _find_top_level_clause(sql, "ORDER BY") is not None:
            raise ValueError(
                "TorchTrajectoryDataset manages ORDER BY automatically. "
                "Remove ORDER BY, add an explicit LIMIT, or pass use_arrow=True"
            )
        if cursor is not None:
            # Compare the same tuple used by ORDER BY, from the least significant
            # key up. Parentheses preserve the precedence of any existing WHERE.
            pred = ""
            for col, value in reversed(list(zip(self.keyset_columns, cursor))):
                literal = self._literal(value)
                tail = f" OR ({col} = {literal} AND {pred})" if pred else ""
                pred = f"({col} > {literal}{tail})"
            where_pos = _find_top_level_clause(sql, "WHERE")
            if where_pos is not None:
                before = sql[:where_pos].rstrip()
                existing = sql[where_pos + 5 :].strip()
                sql = f"{before}\nWHERE ({existing}\n) AND {pred}"
            else:
                sql = f"{sql}\nWHERE {pred}"
        order = ", ".join(f"{col} ASC" for col in self.keyset_columns)
        return f"{sql}\nORDER BY {order} LIMIT {self.page_size + 1}"

    def __iter__(self):
        if self.use_arrow:
            reader = self.client.query_arrow(self.sql, as_pyarrow=True)
            if hasattr(reader, "read_next_batch"):
                for batch in reader:
                    cols = batch.schema.names
                    py_cols = [batch.column(i).to_pylist() for i in range(len(cols))]
                    for row_idx in range(batch.num_rows):
                        item = {cols[c]: py_cols[c][row_idx] for c in range(len(cols))}
                        yield self.transform(item) if self.transform else item
                return

        has_limit = _find_top_level_clause(self.sql, "LIMIT") is not None
        has_group = _find_top_level_clause(self.sql, "GROUP BY") is not None
        if has_limit or has_group:
            res = self.client.query(self.sql)
            cols = res.get("columns", [])
            for r in res.get("rows", []):
                yield self._yield_row(cols, r)
            return

        cursor = expected_next = None
        while True:
            result = self.client.query(self._inject_keyset_clause(cursor))
            cols = result.get("columns", [])
            rows = result.get("rows", [])
            if not rows:
                if expected_next is not None:
                    raise ValueError("keyset result changed while paging")
                return
            missing = [col for col in self.keyset_columns if cols.count(col) != 1]
            if missing:
                raise ValueError("SELECT must project each keyset column once: " + ", ".join(missing))
            indices = [cols.index(col) for col in self.keyset_columns]
            keys = [
                tuple(row.get(col) for col in self.keyset_columns) if isinstance(row, dict)
                else tuple(row[i] for i in indices)
                for row in rows
            ]
            # Validate one extra row so a tie just beyond LIMIT cannot be skipped
            # silently by the next strict greater-than predicate.
            if any(type(value) not in (int, str) for key in keys for value in key):
                raise ValueError("keyset columns must contain non-null integers or strings")
            if len(set(keys)) != len(keys):
                raise ValueError(f"keyset columns must be unique: {self.keyset_columns!r}")
            if expected_next is not None and keys[0] != expected_next:
                raise ValueError("keyset order or data changed while paging")
            for row in rows[:self.page_size]:
                yield self._yield_row(cols, row)
            if len(rows) <= self.page_size:
                return
            cursor = keys[self.page_size - 1]
            expected_next = keys[self.page_size]


# Backward-/forward-compatible aliases alongside `TrajectClient`
TrajectDbClient = TrajectClient
TrajectDB = TrajectClient


class MerkleRolloutDataset:
    """PyTorch (`__len__`, `__getitem__`, `__iter__`) and JAX-friendly RLVR rollout forest dataset.

    Wraps `TrajectClient` / `TrajectDbClient` with ZERO hard dependency on `torch`, `jax`,
    `numpy`, or `pyarrow`. Supports map-style indexing/slicing for PyTorch `DataLoader` as well
    as streaming and columnar PyTree batch iteration (`iter_batches(columnar=True)`) for JAX.
    """

    def __init__(
        self,
        client: TrajectClient,
        *,
        prompt_group: Optional[str] = None,
        project_id: Optional[str] = None,
        gamma: float = 0.99,
        gae_lambda: float = 0.95,
        method: str = "grpo",
        limit: Optional[int] = None,
        hydrate_top_k: int = 0,
        batch_size: int = 256,
        format: str = "json",
        transform: Optional[Callable[[Dict[str, Any]], Any]] = None,
        prefetch: bool = False,
    ):
        self.client = client
        self.prompt_group = prompt_group
        self.project_id = project_id
        self.gamma = gamma
        self.gae_lambda = gae_lambda
        self.method = method
        self.limit = limit
        self.hydrate_top_k = hydrate_top_k
        self.batch_size = max(1, int(batch_size))
        self.format = format
        self.transform = transform
        self._rows: Optional[List[Dict[str, Any]]] = None
        self._summary: Dict[str, Any] = {}
        if prefetch:
            self.refresh()

    @staticmethod
    def _batch_to_rows(batch: Any) -> List[Dict[str, Any]]:
        if isinstance(batch, list):
            return batch
        if hasattr(batch, "to_pylist"):
            return list(batch.to_pylist())
        if hasattr(batch, "schema") and hasattr(batch, "num_rows"):
            cols = batch.schema.names
            py_cols = [batch.column(i).to_pylist() for i in range(len(cols))]
            return [
                {cols[c]: py_cols[c][r] for c in range(len(cols))}
                for r in range(batch.num_rows)
            ]
        if isinstance(batch, dict):
            return [batch]
        raise TypeError(
            "MerkleRolloutDataset received raw binary Arrow IPC bytes without pyarrow installed; "
            "install pyarrow or pass format='json'"
        )

    def refresh(self) -> List[Dict[str, Any]]:
        """Fetch and cache the current rollout forest rows from TrajectDB."""
        fmt = (self.format or "json").strip().lower()
        if fmt == "json":
            resp = self.client.query_rollout_forest(
                prompt_group=self.prompt_group,
                project_id=self.project_id,
                gamma=self.gamma,
                gae_lambda=self.gae_lambda,
                method=self.method,
                limit=self.limit,
                hydrate_top_k=self.hydrate_top_k,
            )
            if isinstance(resp, dict):
                rows = resp.get("rows")
                if rows is None:
                    rows = resp.get("nodes", [])
                self._summary = {k: v for k, v in resp.items() if k not in ("rows", "nodes")}
                self._rows = list(rows or [])
            else:
                self._summary = {}
                self._rows = list(resp or [])
        else:
            collected: List[Dict[str, Any]] = []
            for batch in self.client.stream_rlvr_rollouts(
                prompt_group=self.prompt_group,
                project_id=self.project_id,
                gamma=self.gamma,
                method=self.method,
                batch_size=self.batch_size,
                limit=self.limit,
                format=self.format,
                gae_lambda=self.gae_lambda,
                hydrate_top_k=self.hydrate_top_k,
            ):
                collected.extend(self._batch_to_rows(batch))
            self._rows = collected
        return self._rows

    def _ensure_loaded(self) -> List[Dict[str, Any]]:
        if self._rows is None:
            return self.refresh()
        return self._rows

    @property
    def summary(self) -> Dict[str, Any]:
        """Return forest-level summary metadata (KV-cache hit ratio, fleet mean/variance, etc.)."""
        self._ensure_loaded()
        return dict(self._summary)

    def __len__(self) -> int:
        return len(self._ensure_loaded())

    def __getitem__(self, idx: Any) -> Any:
        rows = self._ensure_loaded()
        if isinstance(idx, slice):
            sliced = rows[idx]
            return [self.transform(r) for r in sliced] if self.transform else sliced
        row = rows[idx]
        return self.transform(row) if self.transform else row

    def __iter__(self) -> Iterator[Any]:
        if self._rows is not None:
            for row in self._rows:
                yield self.transform(row) if self.transform else row
            return
        for batch in self.client.stream_rlvr_rollouts(
            prompt_group=self.prompt_group,
            project_id=self.project_id,
            gamma=self.gamma,
            method=self.method,
            batch_size=self.batch_size,
            limit=self.limit,
            format=self.format,
            gae_lambda=self.gae_lambda,
            hydrate_top_k=self.hydrate_top_k,
        ):
            for row in self._batch_to_rows(batch):
                yield self.transform(row) if self.transform else row

    @staticmethod
    def to_columnar(rows: List[Dict[str, Any]]) -> Dict[str, List[Any]]:
        """Convert a list of rollout row dicts into a JAX-friendly columnar PyTree dict of lists."""
        if not rows:
            return {}
        keys = list(rows[0].keys())
        return {k: [r.get(k) for r in rows] for k in keys}

    def iter_batches(
        self,
        batch_size: Optional[int] = None,
        *,
        columnar: bool = False,
    ) -> Iterator[Any]:
        """Yield rollout batches for PyTorch or JAX (`columnar=True` yields `{col: [...]}` PyTrees)."""
        bs = max(1, int(batch_size or self.batch_size))
        rows = self._ensure_loaded()
        for off in range(0, len(rows), bs):
            chunk = rows[off : off + bs]
            if self.transform is not None:
                chunk = [self.transform(r) for r in chunk]
            if columnar and chunk and isinstance(chunk[0], dict):
                yield self.to_columnar(chunk)
            else:
                yield chunk


# ── Embedded Zero-Server API ("SQLite / DuckDB for AI Agents") via stdlib ctypes ────────────────


class TrajectEmbeddedError(RuntimeError):
    """Error raised by the in-process embedded TrajectDB C-ABI shared library."""


def _native_library_names() -> List[str]:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return ["libtrajectdb.dylib"]
    if sys_name == "windows":
        return ["trajectdb.dll", "libtrajectdb.dll"]
    return ["libtrajectdb.so"]


def _direct_url_repo_roots() -> List[str]:
    """Inspect PEP 610 `direct_url.json` when installed from a local repo checkout (`pip install ./sdk/python`)."""
    roots: List[str] = []
    try:
        import importlib.metadata as _im
        from urllib.parse import unquote, urlparse

        raw = _im.distribution("trajectdb").read_text("direct_url.json")
        if not raw:
            return roots
        info = json.loads(raw)
        url = info.get("url")
        if isinstance(url, str) and url.startswith("file://"):
            parsed = urlparse(url)
            src_dir = unquote(parsed.path)
            if os.name == "nt" and src_dir.startswith("/") and len(src_dir) > 2 and src_dir[2] == ":":
                src_dir = src_dir[1:]
            cand_root = os.path.abspath(os.path.join(src_dir, "..", ".."))
            if os.path.isfile(os.path.join(cand_root, "Cargo.toml")):
                roots.append(cand_root)
            elif os.path.isdir(src_dir):
                roots.append(os.path.abspath(src_dir))
    except Exception:
        pass
    return roots


def _candidate_native_search_dirs() -> List[str]:
    here = os.path.dirname(os.path.abspath(__file__))
    search_dirs: List[str] = [
        os.path.join(here, "_trajectdb_native"),
        here,
    ]
    # Only a source checkout has a sibling Cargo target directory.
    # Never infer a native library from the caller's working directory.
    root = os.path.dirname(os.path.dirname(here))
    if here == os.path.join(root, "sdk", "python") and os.path.isfile(os.path.join(root, "Cargo.toml")):
        search_dirs.extend(
            [
                os.path.join(root, "target", "release"),
                os.path.join(root, "target", "edge"),
                os.path.join(root, "target", "debug"),
            ]
        )

    # Build-time metadata emitted when installed from a source checkout (`pip install ./sdk/python`).
    try:
        import _trajectdb_build_meta  # type: ignore[import-not-found]

        repo_root = getattr(_trajectdb_build_meta, "SOURCE_REPO_ROOT", None)
        if isinstance(repo_root, str) and repo_root:
            search_dirs.extend(
                [
                    os.path.join(repo_root, "target", "release"),
                    os.path.join(repo_root, "target", "edge"),
                    os.path.join(repo_root, "target", "debug"),
                ]
            )
    except Exception:
        pass

    # PEP 610 direct_url.json fallback (handles isolated sdist builds from local checkouts).
    for direct_root in _direct_url_repo_roots():
        search_dirs.extend(
            [
                os.path.join(direct_root, "target", "release"),
                os.path.join(direct_root, "target", "edge"),
                os.path.join(direct_root, "target", "debug"),
                direct_root,
            ]
        )

    # Sibling of `trajectdb` binary on PATH (cargo build produces binary + cdylib side-by-side).
    try:
        import shutil as _shutil

        bin_path = _shutil.which("trajectdb")
        if bin_path:
            bin_dir = os.path.dirname(os.path.realpath(bin_path))
            search_dirs.append(bin_dir)
            search_dirs.append(os.path.abspath(os.path.join(bin_dir, "..", "lib")))
    except Exception:
        pass

    # Explicit dynamic-linker search paths and standard system library directories.
    for env_key in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH"):
        raw_val = os.environ.get(env_key, "")
        for part in raw_val.split(os.pathsep):
            if part:
                search_dirs.append(part)

    if platform.system().lower() != "windows":
        search_dirs.extend(["/usr/local/lib", "/opt/homebrew/lib", "/usr/lib"])

    deduped: List[str] = []
    seen = set()
    for d in search_dirs:
        norm = os.path.abspath(d)
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)
    return deduped


def _find_native_library(lib_path: Optional[str] = None) -> str:
    names = _native_library_names()
    if lib_path:
        if os.path.isdir(lib_path):
            for nm in names:
                cand = os.path.abspath(os.path.join(lib_path, nm))
                if os.path.isfile(cand):
                    return cand
        return lib_path

    env_lib = os.environ.get("TRAJECTDB_LIB_PATH")
    if env_lib:
        if os.path.isdir(env_lib):
            for nm in names:
                cand = os.path.abspath(os.path.join(env_lib, nm))
                if os.path.isfile(cand):
                    return cand
        return env_lib

    for d in _candidate_native_search_dirs():
        for nm in names:
            cand = os.path.abspath(os.path.join(d, nm))
            if os.path.isfile(cand):
                return cand
    raise TrajectEmbeddedError(
        "Native TrajectDB library not found. Pass lib_path or set TRAJECTDB_LIB_PATH."
    )


def _load_trajectdb_cdll(lib_path: Optional[str] = None) -> ctypes.CDLL:
    resolved = _find_native_library(lib_path)
    try:
        lib = ctypes.CDLL(resolved)
    except OSError as exc:
        expected = _native_library_names()[0]
        raise OSError(
            f"{exc}. Could not locate native TrajectDB shared library '{expected}'. "
            f"Build it from a TrajectDB checkout via `cargo build --locked --release --lib` "
            f"(then reinstall `pip install ./sdk/python`), or set TRAJECTDB_LIB_PATH=/path/to/{expected}."
        ) from exc
    lib.trajectdb_version.argtypes = []
    lib.trajectdb_version.restype = ctypes.c_char_p
    lib.trajectdb_last_error.argtypes = []
    lib.trajectdb_last_error.restype = ctypes.c_char_p
    lib.trajectdb_free_string.argtypes = [ctypes.c_void_p]
    lib.trajectdb_free_string.restype = None
    lib.trajectdb_open.argtypes = [ctypes.c_char_p]
    lib.trajectdb_open.restype = ctypes.c_void_p
    lib.trajectdb_save.argtypes = [ctypes.c_void_p]
    lib.trajectdb_save.restype = ctypes.c_int32
    lib.trajectdb_close.argtypes = [ctypes.c_void_p]
    lib.trajectdb_close.restype = ctypes.c_int32
    lib.trajectdb_query_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.trajectdb_query_json.restype = ctypes.c_void_p
    lib.trajectdb_ingest_spans_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.trajectdb_ingest_spans_json.restype = ctypes.c_void_p
    lib.trajectdb_build_ivf_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.trajectdb_build_ivf_json.restype = ctypes.c_void_p
    lib.trajectdb_vector_search_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.trajectdb_vector_search_json.restype = ctypes.c_void_p
    lib.trajectdb_stats_json.argtypes = [ctypes.c_void_p]
    lib.trajectdb_stats_json.restype = ctypes.c_void_p
    lib.trajectdb_pack_tdb.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.trajectdb_pack_tdb.restype = ctypes.c_int32
    lib.trajectdb_unpack_tdb.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.trajectdb_unpack_tdb.restype = ctypes.c_int32
    return lib


class EmbeddedTrajectDb:
    """
    Zero-server, in-process embedded TrajectDB ("SQLite / DuckDB for AI Agents").

    Supports:
    - `":memory:"`    -> ephemeral in-process database
    - `"./agent.tdb"` -> single portable BLAKE3-verified Zstd-LDM `.tdb` file
    - `"./agent_dir"` -> full multi-segment directory store

    Opening a .tdb holds an exclusive lock for this handle's lifetime. After
    a process crash the next open can recover one fully unpacked native workspace.
    Multiple workspaces or an unverified legacy workspace cause an error
    naming the retained paths. Preserve the bundle and those paths for review.
    The .tdb limit is 16 GiB uncompressed, including paths and entry headers.
    Failed packing preserves the previous bundle. A close error identifies the
    retained working directory containing the unsaved changes.
    """

    def __init__(self, path: str = ":memory:", lib_path: Optional[str] = None):
        import threading

        self._lock = threading.RLock()
        self._lib = _load_trajectdb_cdll(lib_path)
        self.path = path
        handle = self._lib.trajectdb_open(path.encode("utf-8"))
        if not handle:
            raise TrajectEmbeddedError(self._last_error("trajectdb_open failed"))
        self._handle: Optional[int] = handle

    def _last_error(self, fallback: str) -> str:
        raw = self._lib.trajectdb_last_error()
        return raw.decode("utf-8", errors="replace") if raw else fallback

    def _require_open(self) -> int:
        if not self._handle:
            raise TrajectEmbeddedError("EmbeddedTrajectDb handle is closed")
        return self._handle

    def _take_json(self, ptr: Optional[int], op: str) -> Dict[str, Any]:
        if not ptr:
            raise TrajectEmbeddedError(self._last_error(f"{op} failed"))
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value
            return json.loads(raw.decode("utf-8")) if raw else {}
        finally:
            self._lib.trajectdb_free_string(ptr)

    @property
    def version(self) -> str:
        raw = self._lib.trajectdb_version()
        return raw.decode("utf-8") if raw else "unknown"

    def ingest_span(self, span: Dict[str, Any]) -> Dict[str, Any]:
        return self.ingest_spans([span])

    def ingest_spans(self, spans: List[Dict[str, Any]]) -> Dict[str, Any]:
        with self._lock:
            h = self._require_open()
            payload = json.dumps(spans).encode("utf-8")
            ptr = self._lib.trajectdb_ingest_spans_json(h, payload)
            return self._take_json(ptr, "ingest_spans")

    def query(self, sql: str) -> Dict[str, Any]:
        with self._lock:
            h = self._require_open()
            ptr = self._lib.trajectdb_query_json(h, sql.encode("utf-8"))
            return self._take_json(ptr, "query")

    def build_ivf_index(
        self,
        items: List[Dict[str, Any]],
        dim: Optional[int] = None,
        metric: str = "cosine",
        nlist: int = 0,
        store_exact_f32: bool = True,
    ) -> Dict[str, Any]:
        with self._lock:
            h = self._require_open()
            req: Dict[str, Any] = {
                "items": items,
                "metric": metric,
                "nlist": nlist,
                "store_exact_f32": store_exact_f32,
            }
            if dim is not None:
                req["dim"] = dim
            ptr = self._lib.trajectdb_build_ivf_json(h, json.dumps(req).encode("utf-8"))
            return self._take_json(ptr, "build_ivf_index")

    def vector_search(
        self,
        vector: List[float],
        k: int = 10,
        nprobe: int = 0,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            h = self._require_open()
            req: Dict[str, Any] = {"vector": vector, "k": k, "nprobe": nprobe}
            if tenant_id is not None:
                req["tenant_id"] = tenant_id
            ptr = self._lib.trajectdb_vector_search_json(h, json.dumps(req).encode("utf-8"))
            return self._take_json(ptr, "vector_search")

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            h = self._require_open()
            ptr = self._lib.trajectdb_stats_json(h)
            return self._take_json(ptr, "stats")

    def save(self) -> None:
        with self._lock:
            h = self._require_open()
            rc = self._lib.trajectdb_save(h)
            if rc != 0:
                raise TrajectEmbeddedError(self._last_error("trajectdb_save failed"))

    def close(self) -> None:
        with self._lock:
            if self._handle:
                h = self._handle
                self._handle = None
                rc = self._lib.trajectdb_close(h)
                if rc != 0:
                    raise TrajectEmbeddedError(self._last_error("trajectdb_close failed"))

    def __enter__(self) -> "EmbeddedTrajectDb":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def open_db(path: str = ":memory:", lib_path: Optional[str] = None) -> EmbeddedTrajectDb:
    """Open an embedded zero-server TrajectDB (`":memory:"`, `"./agent.tdb"`, or directory)."""
    return EmbeddedTrajectDb(path=path, lib_path=lib_path)


# SQLite/DuckDB-style ergonomic alias (`trajectdb.open("./agent.tdb")`)
open = open_db  # noqa: A001


def pack_tdb(src_dir: str, out_tdb: str, lib_path: Optional[str] = None) -> None:
    lib = _load_trajectdb_cdll(lib_path)
    if lib.trajectdb_pack_tdb(src_dir.encode("utf-8"), out_tdb.encode("utf-8")) != 0:
        err = lib.trajectdb_last_error()
        raise TrajectEmbeddedError(err.decode("utf-8") if err else "pack_tdb failed")


def unpack_tdb(tdb_path: str, dst_dir: str, lib_path: Optional[str] = None) -> None:
    lib = _load_trajectdb_cdll(lib_path)
    if lib.trajectdb_unpack_tdb(tdb_path.encode("utf-8"), dst_dir.encode("utf-8")) != 0:
        err = lib.trajectdb_last_error()
        raise TrajectEmbeddedError(err.decode("utf-8") if err else "unpack_tdb failed")
