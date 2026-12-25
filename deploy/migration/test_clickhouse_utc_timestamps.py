#!/usr/bin/env python3
"""Unit tests for UTC timestamp extraction, exact ns parsing, and shadow-diff timestamp parity.

ClickHouse prints `DateTime` / `DateTime64(N, 'Asia/Kolkata')` values as offset-less local wall
clock strings under its default `date_time_output_format=simple`. Without `session_timezone=UTC`
and `date_time_output_format=iso`, the migrator parses local wall-clock strings as UTC and shifts
every `start_ns` / `end_ns` by the zone offset (e.g. +19,800s for `Asia/Kolkata`).

Run with:
    python3 -m unittest discover -s deploy/migration -p 'test_clickhouse_utc_timestamps.py' -v
"""

import datetime as dt
import http.server
import importlib.util
import json
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
MIGRATE_PY = HERE / "clickhouse_to_trajectdb.py"

spec = importlib.util.spec_from_file_location("clickhouse_to_trajectdb_utc_ts", MIGRATE_PY)
assert spec and spec.loader
mig = importlib.util.module_from_spec(spec)
sys.modules["clickhouse_to_trajectdb_utc_ts"] = mig
spec.loader.exec_module(mig)

_EPOCH_UTC = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
_DELTA_2026_01_02 = dt.datetime(2026, 1, 2, 0, 0, 0, tzinfo=dt.timezone.utc) - _EPOCH_UTC
BASE_SEC = _DELTA_2026_01_02.days * 86_400 + _DELTA_2026_01_02.seconds
BASE_NS = BASE_SEC * 1_000_000_000
IST_SHIFT_NS = 19_800 * 1_000_000_000


class RecordingClickHouseHandler(http.server.BaseHTTPRequestHandler):
    """Simulates a ClickHouse server with non-UTC local timezone (`Asia/Kolkata`).

    Returns unambiguous ISO-8601 UTC strings when `date_time_output_format=iso` and
    `session_timezone=UTC` are supplied, and offset-less `Asia/Kolkata` local text otherwise.
    """

    seen_requests: List[Tuple[Dict[str, List[str]], str]] = []

    def log_message(self, *args) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8")
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        type(self).seen_requests.append((qs, body))

        is_iso_utc = (
            qs.get("date_time_output_format") == ["iso"]
            and qs.get("session_timezone") == ["UTC"]
        )
        if is_iso_utc:
            rows = [
                {
                    "id": "0000000000000001",
                    "trace_id": "00000000000000000000000000000001",
                    "kind_label": "DateTime",
                    "start_time": "2026-01-02T00:00:00Z",
                    "end_time": "2026-01-02T00:00:01Z",
                },
                {
                    "id": "0000000000000002",
                    "trace_id": "00000000000000000000000000000001",
                    "kind_label": "DateTime64(3)",
                    "start_time": "2026-01-02T00:00:00.123Z",
                    "end_time": "2026-01-02T00:00:01.456Z",
                },
                {
                    "id": "0000000000000003",
                    "trace_id": "00000000000000000000000000000001",
                    "kind_label": "DateTime64(9)",
                    "start_time": "2026-01-02T00:00:00.123456789Z",
                    "end_time": "2026-01-02T00:00:01.987654321Z",
                },
            ]
        else:
            rows = [
                {
                    "id": "0000000000000001",
                    "trace_id": "00000000000000000000000000000001",
                    "kind_label": "DateTime",
                    "start_time": "2026-01-02 05:30:00",
                    "end_time": "2026-01-02 05:30:01",
                },
                {
                    "id": "0000000000000002",
                    "trace_id": "00000000000000000000000000000001",
                    "kind_label": "DateTime64(3)",
                    "start_time": "2026-01-02 05:30:00.123",
                    "end_time": "2026-01-02 05:30:01.456",
                },
                {
                    "id": "0000000000000003",
                    "trace_id": "00000000000000000000000000000001",
                    "kind_label": "DateTime64(9)",
                    "start_time": "2026-01-02 05:30:00.123456789",
                    "end_time": "2026-01-02 05:30:01.987654321",
                },
            ]

        payload = ("\n".join(json.dumps(r) for r in rows) + "\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class MockNonUtcClickHouse:
    def __enter__(self) -> "MockNonUtcClickHouse":
        RecordingClickHouseHandler.seen_requests = []
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), RecordingClickHouseHandler
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @property
    def seen_requests(self) -> List[Tuple[Dict[str, List[str]], str]]:
        return RecordingClickHouseHandler.seen_requests


class TestClickHouseUtcQuerySettings(unittest.TestCase):
    def test_query_requests_utc_session_and_iso_output_format(self):
        with MockNonUtcClickHouse() as ch_srv:
            client = mig.ClickHouseClient(ch_srv.url, max_retries=1, timeout_secs=5.0)
            rows = client.query_json_each_row("SELECT * FROM spans")

        self.assertEqual(len(ch_srv.seen_requests), 1)
        qs, body = ch_srv.seen_requests[0]
        self.assertEqual(qs.get("session_timezone"), ["UTC"])
        self.assertEqual(qs.get("date_time_output_format"), ["iso"])
        self.assertIn("date_time_output_format='iso'", body)

        mapped = [mig.map_clickhouse_span(r) for r in rows]
        self.assertEqual(mapped[0]["start_ns"], BASE_NS)
        self.assertEqual(mapped[0]["end_ns"], BASE_NS + 1_000_000_000)
        self.assertEqual(mapped[1]["start_ns"], BASE_NS + 123_000_000)
        self.assertEqual(mapped[1]["end_ns"], BASE_NS + 1_456_000_000)
        self.assertEqual(mapped[2]["start_ns"], BASE_NS + 123_456_789)
        self.assertEqual(mapped[2]["end_ns"], BASE_NS + 1_987_654_321)


class TestParseTimestampToNs(unittest.TestCase):
    def test_iso_utc_and_non_utc_offsets_exact_ns(self):
        cases = [
            ("2026-01-02T00:00:00Z", BASE_NS),
            ("2026-01-02T00:00:00.123Z", BASE_NS + 123_000_000),
            ("2026-01-02T00:00:00.123456789Z", BASE_NS + 123_456_789),
            ("2026-01-02t00:00:00.123456789z", BASE_NS + 123_456_789),
            ("2026-01-02T05:30:00.123456789+05:30", BASE_NS + 123_456_789),
            ("2026-01-02T05:30:00.123456789+0530", BASE_NS + 123_456_789),
            ("2026-01-02T05:00:00+05", BASE_NS),
            ("2026-01-01T19:00:00.123456789-05:00", BASE_NS + 123_456_789),
            ("2026-01-02 05:30:00.123456789+05:30", BASE_NS + 123_456_789),
            ("2026-01-02", BASE_NS),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(mig.parse_timestamp_to_ns(raw), expected)

    def test_numeric_epoch_strings_preserve_full_nanosecond_precision(self):
        target_ns = BASE_NS + 123_456_789
        self.assertEqual(mig.parse_timestamp_to_ns(str(target_ns)), target_ns)
        self.assertEqual(mig.parse_timestamp_to_ns(target_ns), target_ns)
        self.assertEqual(mig.parse_timestamp_to_ns(f"{BASE_SEC}.123456789"), target_ns)
        self.assertEqual(mig.parse_timestamp_to_ns(f"{BASE_SEC * 1_000 + 123}.456789"), target_ns)
        self.assertEqual(
            mig.parse_timestamp_to_ns(f"{BASE_SEC * 1_000_000 + 123_456}.789"), target_ns
        )
        self.assertEqual(mig.parse_timestamp_to_ns(str(BASE_SEC)), BASE_NS)

    def test_invalid_fractional_timestamp_returns_none(self):
        self.assertIsNone(mig.parse_timestamp_to_ns("2026-01-02T00:00:00.abcZ"))
        self.assertIsNone(mig.parse_timestamp_to_ns("2026-01-02T00:00:00.Z"))

    def test_format_ns_to_utc_ch_timestamp(self):
        self.assertEqual(
            mig.format_ns_to_utc_ch_timestamp(BASE_NS + 123_456_789),
            "2026-01-02 00:00:00.123456789",
        )
        self.assertEqual(
            mig.format_ns_to_utc_ch_timestamp(BASE_NS),
            "2026-01-02 00:00:00.000000000",
        )

    def test_signed_ns_and_format_preserve_pre_1970_and_post_2262_timestamps(self):
        cases = [
            ("1900-01-01T00:00:00Z", -2_208_988_800_000_000_000, "1900-01-01 00:00:00.000000000"),
            ("1950-01-01T00:00:00.000Z", -631_152_000_000_000_000, "1950-01-01 00:00:00.000000000"),
            (
                "1950-06-15T05:30:00.123456789+05:30",
                -616_895_999_876_543_211,
                "1950-06-15 00:00:00.123456789",
            ),
            (
                "1969-12-31T23:59:59.123456789Z",
                -876_543_211,
                "1969-12-31 23:59:59.123456789",
            ),
            ("1969-12-31T23:59:59.999999999Z", -1, "1969-12-31 23:59:59.999999999"),
            ("1970-01-01T05:29:59.999999999+05:30", -1, "1969-12-31 23:59:59.999999999"),
            ("1970-01-01T00:00:00Z", 0, "1970-01-01 00:00:00.000000000"),
        ]
        for raw, expected_signed_ns, expected_ch_lit in cases:
            with self.subTest(raw=raw):
                signed_ns = mig.parse_timestamp_to_signed_ns(raw)
                self.assertEqual(signed_ns, expected_signed_ns)
                self.assertEqual(mig.format_ns_to_utc_ch_timestamp(signed_ns), expected_ch_lit)
                # Unsigned helper still clamps negative epochs to 0 for TrajectDB u64 span fields.
                self.assertEqual(mig.parse_timestamp_to_ns(raw), max(0, expected_signed_ns))

        # Post-2262 DateTime64(0..8) timestamps fall back to scale 8 instead of overflowing DateTime64(9).
        self.assertEqual(
            mig._format_ch_utc_datetime64_expr("2299-12-31T23:59:59.999Z"),
            "toDateTime64('2299-12-31 23:59:59.99900000', 8, 'UTC')",
        )


class TestKeysetPaginationAndCutoffUtc(unittest.TestCase):
    def test_span_keyset_cursor_uses_explicit_utc_datetime64_literal(self):
        captured: List[str] = []

        class StubCH(mig.ClickHouseClient):
            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                captured.append(sql)
                return []

        ch = StubCH("http://127.0.0.1:8123")
        for last_ts, expected_lit in [
            ("2026-01-02T00:00:00Z", "2026-01-02 00:00:00.000000000"),
            ("2026-01-02T00:00:00.123Z", "2026-01-02 00:00:00.123000000"),
            ("2026-01-02T00:00:00.123456789Z", "2026-01-02 00:00:00.123456789"),
            ("2026-01-02T05:30:00.123456789+05:30", "2026-01-02 00:00:00.123456789"),
            ("2026-01-02T05:30:00.123456789+0530", "2026-01-02 00:00:00.123456789"),
        ]:
            with self.subTest(last_ts=last_ts):
                captured.clear()
                ch.fetch_batch_keyset(
                    table="spans",
                    partition_mode="all",
                    partition_key="all",
                    batch_size=100,
                    last_ts=last_ts,
                    last_id="000000000000000a",
                )
                self.assertEqual(len(captured), 1)
                expected_expr = f"toDateTime64('{expected_lit}', 9, 'UTC')"
                self.assertIn(
                    f"(start_time > {expected_expr} OR "
                    f"(start_time = {expected_expr} AND id > '000000000000000a'))",
                    captured[0],
                )
                self.assertNotIn(f"'{last_ts}'", captured[0])

    def test_cutoff_ts_normalizes_non_utc_offset_and_preserves_nanoseconds(self):
        eff_std = mig.compute_effective_cutoff_ts("2026-01-02T05:30:00+05:30", overlap_secs=30)
        self.assertEqual(eff_std, "2026-01-02 00:00:30.000000")
        self.assertEqual(
            mig.cutoff_predicate_for_table("spans", eff_std),
            "`start_time` <= toDateTime64('2026-01-02 00:00:30.000000', 6, 'UTC')",
        )

        eff_compact = mig.compute_effective_cutoff_ts("2026-01-02T05:30:00+0530", overlap_secs=0)
        self.assertEqual(eff_compact, "2026-01-02 00:00:00.000000")

        eff_ns = mig.compute_effective_cutoff_ts(
            "2026-01-02T05:30:00.123456789+05:30", overlap_secs=0
        )
        self.assertEqual(eff_ns, "2026-01-02 00:00:00.123456789")
        self.assertEqual(
            mig.cutoff_predicate_for_table("spans", eff_ns),
            "`start_time` <= toDateTime64('2026-01-02 00:00:00.123456789', 9, 'UTC')",
        )

    def test_custom_table_datetime_keyset_uses_explicit_utc_datetime64_literal(self):
        captured: List[str] = []

        class StubCustomCH(mig.ClickHouseClient):
            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                captured.append(sql)
                return []

        ch = StubCustomCH("http://127.0.0.1:8123")
        for col_type, cursor_ts, expected_lit in [
            ("DateTime('Asia/Kolkata')", "2026-01-02T00:00:00Z", "2026-01-02 00:00:00.000000000"),
            (
                "DateTime64(3, 'Asia/Kolkata')",
                "2026-01-02T00:00:00.123Z",
                "2026-01-02 00:00:00.123000000",
            ),
            (
                "Nullable(DateTime64(9, 'Asia/Kolkata'))",
                "2026-01-02T00:00:00.123456789Z",
                "2026-01-02 00:00:00.123456789",
            ),
        ]:
            with self.subTest(col_type=col_type):
                captured.clear()
                cursor = json.dumps({"k": ["acme", cursor_ts, 7], "s": 1})
                ch.fetch_batch_keyset(
                    table="custom_events",
                    partition_mode="all",
                    partition_key="all",
                    batch_size=50,
                    last_id=cursor,
                    custom_order_cols=("tenant_id", "event_time", "seq"),
                    custom_order_col_types={
                        "tenant_id": "String",
                        "event_time": col_type,
                        "seq": "UInt64",
                    },
                )
                self.assertEqual(len(captured), 1)
                expected_expr = f"toDateTime64('{expected_lit}', 9, 'UTC')"
                self.assertIn(f"`event_time` > {expected_expr}", captured[0])
                self.assertIn(f"`event_time` = {expected_expr}", captured[0])
                self.assertNotIn(f"'{cursor_ts}'", captured[0])
                self.assertIn("`tenant_id` = 'acme'", captured[0])
                self.assertIn("`seq` >= 7", captured[0])

    def test_pre_1970_span_and_custom_keyset_cursors_do_not_clamp_to_epoch(self):
        captured: List[str] = []

        class StubPre1970CH(mig.ClickHouseClient):
            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                captured.append(sql)
                return []

        ch = StubPre1970CH("http://127.0.0.1:8123")
        for col_type, cursor_ts, expected_lit in [
            (
                "DateTime64(3, 'Asia/Kolkata')",
                "1900-01-01T00:00:00.000Z",
                "1900-01-01 00:00:00.000000000",
            ),
            (
                "DateTime64(6, 'UTC')",
                "1950-01-01T00:00:00.000000Z",
                "1950-01-01 00:00:00.000000000",
            ),
            (
                "Nullable(DateTime64(9, 'America/New_York'))",
                "1969-12-31T23:59:59.999999999Z",
                "1969-12-31 23:59:59.999999999",
            ),
        ]:
            with self.subTest(kind="custom", cursor_ts=cursor_ts):
                captured.clear()
                cursor = json.dumps({"k": [cursor_ts], "s": 50})
                ch.fetch_batch_keyset(
                    table="historical_events",
                    partition_mode="all",
                    partition_key="all",
                    batch_size=50,
                    last_id=cursor,
                    custom_order_cols=("ts",),
                    custom_order_col_types={"ts": col_type},
                )
                self.assertEqual(len(captured), 1)
                expected_expr = f"toDateTime64('{expected_lit}', 9, 'UTC')"
                self.assertIn(f"(`ts` >= {expected_expr} OR `ts` IS NULL)", captured[0])
                self.assertNotIn("1970-01-01", captured[0])

        captured.clear()
        ch.fetch_batch_keyset(
            table="spans",
            partition_mode="all",
            partition_key="all",
            batch_size=50,
            last_ts="1950-01-01T00:00:00.123456789Z",
            last_id="000000000000000a",
        )
        self.assertEqual(len(captured), 1)
        expected_span_expr = "toDateTime64('1950-01-01 00:00:00.123456789', 9, 'UTC')"
        self.assertIn(
            f"(start_time > {expected_span_expr} OR "
            f"(start_time = {expected_span_expr} AND id > '000000000000000a'))",
            captured[0],
        )
        self.assertNotIn("1970-01-01", captured[0])

    def test_pre_1970_custom_table_datetime64_multipage_keyset_pagination_zero_skips(self):
        """Multi-page custom-table DateTime64 migration across pre-1970, epoch, post-1970, and NULL."""
        buckets: List[Tuple[Optional[str], int]] = [
            ("1900-01-01T00:00:00.000000000Z", 60),
            ("1950-01-01T00:00:00.000000000Z", 100),
            ("1960-01-01T00:00:00.000000000Z", 100),
            ("1969-12-31T23:59:59.999999999Z", 60),
            ("1970-01-01T00:00:00.000000000Z", 10),
            ("2020-01-01T00:00:00.000000000Z", 100),
            (None, 15),
        ]
        expected_rows: List[Dict[str, Any]] = []
        seq = 0
        for ts_iso, count in buckets:
            for _ in range(count):
                expected_rows.append({"ts": ts_iso, "seq": seq})
                seq += 1

        class SqliteDateTime64CH(mig.ClickHouseClient):
            def __init__(self, rows: Sequence[Dict[str, Any]]) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")
                self.queries: List[str] = []
                self.conn = sqlite3.connect(":memory:")
                self.conn.row_factory = sqlite3.Row

                def ch_to_datetime64(lit: str, _scale: int, tz: str) -> int:
                    if tz != "UTC":
                        raise ValueError(f"expected UTC timezone, got {tz!r}")
                    ns = mig.parse_timestamp_to_signed_ns(lit)
                    if ns is None:
                        raise ValueError(f"invalid DateTime64 literal: {lit!r}")
                    return ns

                self.conn.create_function("toDateTime64", 3, ch_to_datetime64)
                self.conn.execute(
                    "CREATE TABLE `historical_events` (`ts` INTEGER, `seq` INTEGER)"
                )
                self.conn.executemany(
                    "INSERT INTO `historical_events` (`ts`, `seq`) VALUES (?, ?)",
                    [
                        (
                            None if r["ts"] is None else mig.parse_timestamp_to_signed_ns(r["ts"]),
                            r["seq"],
                        )
                        for r in rows
                    ],
                )
                self.conn.commit()

            def close(self) -> None:
                self.conn.close()

            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                self.queries.append(sql)
                if "FROM system.columns" in sql:
                    return [
                        {
                            "name": "ts",
                            "type": "Nullable(DateTime64(9, 'Asia/Kolkata'))",
                            "default_kind": "",
                        },
                        {"name": "seq", "type": "UInt64", "default_kind": ""},
                    ]
                if "FROM system.tables" in sql:
                    return [{"sorting_key": "ts"}]
                if "FROM system.parts" in sql:
                    cnt = self.conn.execute("SELECT COUNT(*) FROM `historical_events`").fetchone()[0]
                    return [{"partition_key": "all", "total_rows": cnt}]
                sqlite_sql = re.sub(r"\bFINAL\b", "", sql)
                out: List[Dict[str, Any]] = []
                for row in self.conn.execute(sqlite_sql).fetchall():
                    ts_val = row["ts"]
                    ts_iso = (
                        None
                        if ts_val is None
                        else mig.format_ns_to_utc_ch_timestamp(ts_val).replace(" ", "T") + "Z"
                    )
                    out.append({"ts": ts_iso, "seq": row["seq"]})
                return out

        class RecordingCustomTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.rows: List[Dict[str, Any]] = []

            def insert_custom_rows_jsoneachrow(
                self,
                table: str,
                rows: Sequence[Dict[str, Any]],
                idempotency_key: str,
            ) -> Tuple[str, str]:
                self.rows.extend(dict(r) for r in rows)
                return ("", "ok")

        ch = SqliteDateTime64CH(expected_rows)
        tdb = RecordingCustomTDB()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["historical_events"],
                        batch_size=50,
                        workers=1,
                        resume=False,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["rows_migrated"], len(expected_rows))
        self.assertEqual(len(tdb.rows), len(expected_rows))
        self.assertEqual(
            Counter((r["ts"], r["seq"]) for r in tdb.rows),
            Counter((r["ts"], r["seq"]) for r in expected_rows),
        )

        page_queries = [q for q in ch.queries if q.startswith("SELECT * FROM")]
        self.assertGreaterEqual(len(page_queries), 9)
        all_pages_sql = "\n".join(page_queries)
        self.assertIn("toDateTime64('1900-01-01 00:00:00.000000000', 9, 'UTC')", all_pages_sql)
        self.assertIn("toDateTime64('1950-01-01 00:00:00.000000000', 9, 'UTC')", all_pages_sql)
        self.assertIn("toDateTime64('1960-01-01 00:00:00.000000000', 9, 'UTC')", all_pages_sql)
        self.assertIn("toDateTime64('1969-12-31 23:59:59.999999999', 9, 'UTC')", all_pages_sql)
        self.assertIn("toDateTime64('2020-01-01 00:00:00.000000000', 9, 'UTC')", all_pages_sql)

    def test_cutoff_ts_end_to_end_include_exclude_parity_with_non_utc_source(self):
        # Rows stored at exact UTC instants on a simulated Asia/Kolkata ClickHouse server:
        # 1 ns before cutoff, exactly at cutoff, 1 ns after cutoff, and +5h30m later.
        cutoff_ns = BASE_NS + 123_456_789
        source_rows = [
            {
                "id": "0000000000000001",
                "trace_id": "00000000000000000000000000000001",
                "model": "gpt-4o",
                "status": "OK",
                "cost": 0.1,
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "start_ns": cutoff_ns - 1,
                "end_ns": cutoff_ns + 1_000,
            },
            {
                "id": "0000000000000002",
                "trace_id": "00000000000000000000000000000002",
                "model": "gpt-4o",
                "status": "ERROR",
                "cost": 0.2,
                "prompt_tokens": 20,
                "completion_tokens": 10,
                "start_ns": cutoff_ns,
                "end_ns": cutoff_ns + 2_000,
            },
            {
                "id": "0000000000000003",
                "trace_id": "00000000000000000000000000000003",
                "model": "gpt-4o",
                "status": "ERROR",
                "cost": 0.3,
                "prompt_tokens": 30,
                "completion_tokens": 15,
                "start_ns": cutoff_ns + 1,
                "end_ns": cutoff_ns + 3_000,
            },
            {
                "id": "0000000000000004",
                "trace_id": "00000000000000000000000000000004",
                "model": "gpt-4o",
                "status": "OK",
                "cost": 0.4,
                "prompt_tokens": 40,
                "completion_tokens": 20,
                "start_ns": cutoff_ns + IST_SHIFT_NS,
                "end_ns": cutoff_ns + IST_SHIFT_NS + 4_000,
            },
        ]

        def fmt_ch_ts(ns: int, iso_utc: bool) -> str:
            if iso_utc:
                return mig.format_ns_to_utc_ch_timestamp(ns).replace(" ", "T") + "Z"
            return mig.format_ns_to_utc_ch_timestamp(ns + IST_SHIFT_NS)

        class CutoffParityHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                sql = self.rfile.read(length).decode("utf-8")
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                iso_utc = qs.get("date_time_output_format") == ["iso"]

                if "FROM system.parts" in sql:
                    rows_out: List[Dict[str, Any]] = [
                        {"partition_key": "all", "total_rows": len(source_rows)}
                    ]
                elif "FROM system.columns" in sql:
                    rows_out = [
                        {"name": "id", "type": "String", "default_kind": ""},
                        {"name": "trace_id", "type": "String", "default_kind": ""},
                        {"name": "start_time", "type": "DateTime64(9, 'Asia/Kolkata')", "default_kind": ""},
                        {"name": "end_time", "type": "DateTime64(9, 'Asia/Kolkata')", "default_kind": ""},
                        {"name": "model", "type": "String", "default_kind": ""},
                    ]
                else:
                    matched = list(source_rows)
                    m_cut = re.search(
                        r"`start_time` <= toDateTime64\('([^']+)', (\d+), 'UTC'\)", sql
                    )
                    if m_cut:
                        cut_ns = mig.parse_timestamp_to_ns(m_cut.group(1))
                        assert cut_ns is not None
                        matched = [r for r in matched if r["start_ns"] <= cut_ns]
                    m_key = re.search(
                        r"\(start_time > toDateTime64\('([^']+)', 9, 'UTC'\) OR "
                        r"\(start_time = toDateTime64\('([^']+)', 9, 'UTC'\) AND id > '([^']+)'\)\)",
                        sql,
                    )
                    if m_key:
                        c_ns = mig.parse_timestamp_to_ns(m_key.group(1))
                        assert c_ns is not None and m_key.group(1) == m_key.group(2)
                        c_id = m_key.group(3)
                        matched = [
                            r for r in matched if (r["start_ns"], r["id"]) > (c_ns, c_id)
                        ]
                    matched.sort(key=lambda r: (r["start_ns"], r["id"]))

                    if "AS total_rows" in sql:
                        rows_out = [{"total_rows": len(matched)}]
                    elif "AS error_count" in sql:
                        rows_out = [
                            {"error_count": sum(1 for r in matched if r["status"] == "ERROR")}
                        ]
                    elif "AS distinct_traces" in sql:
                        rows_out = [
                            {"distinct_traces": len({r["trace_id"] for r in matched})}
                        ]
                    elif "GROUP BY model" in sql:
                        rows_out = (
                            [
                                {
                                    "model": "gpt-4o",
                                    "cnt": len(matched),
                                    "total_cost": sum(r["cost"] for r in matched),
                                    "total_input_tokens": sum(r["prompt_tokens"] for r in matched),
                                    "total_output_tokens": sum(
                                        r["completion_tokens"] for r in matched
                                    ),
                                }
                            ]
                            if matched
                            else []
                        )
                    elif sql.startswith("SELECT * FROM"):
                        m_lim = re.search(r"\bLIMIT\s+(\d+)", sql)
                        lim = int(m_lim.group(1)) if m_lim else len(matched)
                        rows_out = [
                            {
                                "id": r["id"],
                                "trace_id": r["trace_id"],
                                "model": r["model"],
                                "status": r["status"],
                                "cost": r["cost"],
                                "prompt_tokens": r["prompt_tokens"],
                                "completion_tokens": r["completion_tokens"],
                                "start_time": fmt_ch_ts(r["start_ns"], iso_utc),
                                "end_time": fmt_ch_ts(r["end_ns"], iso_utc),
                            }
                            for r in matched[:lim]
                        ]
                    else:
                        rows_out = [
                            {
                                "id": r["id"],
                                "trace_id": r["trace_id"],
                                "model": r["model"],
                                "status": r["status"],
                                "cost": r["cost"],
                                "prompt_tokens": r["prompt_tokens"],
                                "completion_tokens": r["completion_tokens"],
                                "start_ns": str(r["start_ns"]),
                                "end_ns": str(r["end_ns"]),
                            }
                            for r in matched
                        ]

                payload = (
                    "\n".join(json.dumps(r) for r in rows_out) + ("\n" if rows_out else "")
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        class InMemoryTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__("http://127.0.0.1:4318")
                self.spans: Dict[str, Dict[str, Any]] = {}

            def ingest_spans_batch(
                self, spans: Sequence[Dict[str, Any]], idempotency_key: str
            ) -> Tuple[str, str]:
                for sp in spans:
                    self.spans[sp["span_id"]] = dict(sp)
                return ("", "ok")

            def query_sql(self, sql: str) -> List[Dict[str, Any]]:
                rows = list(self.spans.values())
                m_cut = re.search(r"start_time <= '([^']+)'", sql)
                if m_cut:
                    cut_ns = mig.parse_timestamp_to_ns(m_cut.group(1))
                    assert cut_ns is not None
                    rows = [r for r in rows if r["start_ns"] <= cut_ns]
                if "AS total_rows" in sql:
                    return [{"total_rows": len(rows)}]
                if "AS error_count" in sql:
                    return [{"error_count": sum(1 for r in rows if r["status"] == "ERROR")}]
                if "AS distinct_traces" in sql:
                    return [{"distinct_traces": len({r["trace_id"] for r in rows})}]
                if "GROUP BY model" in sql:
                    return (
                        [
                            {
                                "model": "gpt-4o",
                                "cnt": len(rows),
                                "total_cost": sum(r["cost_usd"] for r in rows),
                                "total_input_tokens": sum(r["input_tokens"] for r in rows),
                                "total_output_tokens": sum(r["output_tokens"] for r in rows),
                            }
                        ]
                        if rows
                        else []
                    )
                m_sid = re.search(r"span_id = '([^']+)'", sql)
                if m_sid and m_sid.group(1) in self.spans:
                    return [self.spans[m_sid.group(1)]]
                return []

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CutoffParityHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            ch = mig.ClickHouseClient(
                f"http://127.0.0.1:{srv.server_address[1]}", max_retries=1, timeout_secs=5.0
            )
            tdb = InMemoryTDB()
            ist_cutoff = "2026-01-02T05:30:00.123456789+05:30"
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    mig_report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["spans"],
                        batch_size=1,
                        workers=1,
                        resume=False,
                        cutoff_ts=ist_cutoff,
                        overlap_secs=0,
                    )
                finally:
                    journal.close()
            self.assertEqual(mig_report["rows_migrated"], 2)
            self.assertEqual(
                sorted(tdb.spans.keys()),
                ["0000000000000001", "0000000000000002"],
            )
            self.assertEqual(tdb.spans["0000000000000001"]["start_ns"], cutoff_ns - 1)
            self.assertEqual(tdb.spans["0000000000000002"]["start_ns"], cutoff_ns)

            diff_report = mig.run_shadow_diff(
                ch=ch,
                tdb=tdb,
                tables=["spans"],
                sample_size=5,
                cutoff_ts=ist_cutoff,
                overlap_secs=0,
            )
            self.assertTrue(diff_report["parity_ok"], diff_report)
            self.assertEqual(diff_report["checks"]["total_row_count"]["clickhouse"], 2)
            self.assertEqual(diff_report["checks"]["total_row_count"]["trajectdb"], 2)
            self.assertEqual(diff_report["checks"]["sample_point_lookups"]["matched"], 2)
            self.assertEqual(diff_report["checks"]["sample_point_lookups"]["mismatches"], 0)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)


class StubShadowCH(mig.ClickHouseClient):
    def __init__(
        self,
        samples: Sequence[Dict[str, Any]],
        columns: Optional[Sequence[str]] = ("id", "trace_id", "start_time", "end_time", "model"),
    ) -> None:
        super().__init__("http://127.0.0.1:8123")
        self.samples = list(samples)
        self.columns = list(columns) if columns is not None else []
        self.queries: List[str] = []

    def get_table_columns(self, table: str) -> List[str]:
        return list(self.columns)

    def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
        self.queries.append(sql)
        if "AS total_rows" in sql:
            return [{"total_rows": len(self.samples)}]
        if "AS error_count" in sql:
            return [{"error_count": 0}]
        if "AS distinct_traces" in sql:
            return [{"distinct_traces": 1}]
        if "GROUP BY model" in sql:
            return [
                {
                    "model": "gpt-4o",
                    "cnt": len(self.samples),
                    "total_cost": 0.0,
                    "total_input_tokens": 0,
                    "total_output_tokens": 0,
                }
            ]
        return list(self.samples)


class StubShadowTDB(mig.TrajectDbClient):
    def __init__(self, rows_by_span_id: Dict[str, Dict[str, Any]]) -> None:
        super().__init__("http://127.0.0.1:4318")
        self.rows_by_span_id = rows_by_span_id
        self.queries: List[str] = []

    def query_sql(self, sql: str) -> List[Dict[str, Any]]:
        self.queries.append(sql)
        if "AS total_rows" in sql:
            return [{"total_rows": len(self.rows_by_span_id)}]
        if "AS error_count" in sql:
            return [{"error_count": 0}]
        if "AS distinct_traces" in sql:
            return [{"distinct_traces": 1}]
        if "GROUP BY model" in sql:
            return [
                {
                    "model": "gpt-4o",
                    "cnt": len(self.rows_by_span_id),
                    "total_cost": 0.0,
                    "total_input_tokens": 0,
                    "total_output_tokens": 0,
                }
            ]
        for sid, row in self.rows_by_span_id.items():
            if f"span_id = '{sid}'" in sql:
                return [row]
        return []


class TestShadowDiffTimestampVerification(unittest.TestCase):
    def _base_sample(self, end_ns: Optional[Any] = str(BASE_NS + 1_987_654_321)) -> Dict[str, Any]:
        return {
            "id": "0000000000000001",
            "trace_id": "00000000000000000000000000000001",
            "model": "gpt-4o",
            "status": "OK",
            "cost": 0.0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "start_ns": str(BASE_NS + 123_456_789),
            "end_ns": end_ns,
        }

    def _base_tdb_row(
        self,
        start_ns: Optional[int] = BASE_NS + 123_456_789,
        end_ns: Optional[int] = BASE_NS + 1_987_654_321,
    ) -> Dict[str, Any]:
        return {
            "span_id": "0000000000000001",
            "trace_id": "00000000000000000000000000000001",
            "model": "gpt-4o",
            "status": "OK",
            "cost_usd": 0.0,
            "input_tokens": 0,
            "output_tokens": 0,
            "start_ns": start_ns,
            "end_ns": end_ns,
        }

    def test_shadow_diff_queries_unix_nano_and_passes_on_exact_match(self):
        ch = StubShadowCH([self._base_sample()])
        tdb = StubShadowTDB({"0000000000000001": self._base_tdb_row()})
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        sample_ch_sql = [q for q in ch.queries if "ORDER BY start_time ASC, id ASC" in q][0]
        self.assertIn("toUnixTimestamp64Nano(toDateTime64(start_time, 9)) AS start_ns", sample_ch_sql)
        self.assertIn("toUnixTimestamp64Nano(toDateTime64(end_time, 9)) AS end_ns", sample_ch_sql)

        sample_tdb_sql = [q for q in tdb.queries if "WHERE span_id =" in q][0]
        self.assertIn("start_ns", sample_tdb_sql)
        self.assertIn("end_ns", sample_tdb_sql)

        self.assertTrue(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["matched"], 1)
        self.assertEqual(report["checks"]["sample_point_lookups"]["mismatches"], 0)

    def test_shadow_diff_fails_on_ist_shifted_start_ns(self):
        ch = StubShadowCH([self._base_sample()])
        tdb = StubShadowTDB(
            {"0000000000000001": self._base_tdb_row(start_ns=BASE_NS + 123_456_789 + IST_SHIFT_NS)}
        )
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        self.assertFalse(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["mismatches"], 1)
        self.assertEqual(
            report["diffs"][0]["clickhouse"]["start_ns"], BASE_NS + 123_456_789
        )

    def test_shadow_diff_fails_on_single_nanosecond_shift(self):
        ch = StubShadowCH([self._base_sample()])
        tdb = StubShadowTDB(
            {"0000000000000001": self._base_tdb_row(start_ns=BASE_NS + 123_456_790)}
        )
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        self.assertFalse(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["mismatches"], 1)

    def test_shadow_diff_fails_on_shifted_end_ns(self):
        ch = StubShadowCH([self._base_sample()])
        tdb = StubShadowTDB(
            {"0000000000000001": self._base_tdb_row(end_ns=BASE_NS + 1_987_654_321 + IST_SHIFT_NS)}
        )
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        self.assertFalse(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["mismatches"], 1)
        self.assertEqual(
            report["diffs"][0]["clickhouse"]["end_ns"], BASE_NS + 1_987_654_321
        )

    def test_shadow_diff_fails_on_missing_target_start_ns(self):
        ch = StubShadowCH([self._base_sample()])
        tdb = StubShadowTDB({"0000000000000001": self._base_tdb_row(start_ns=None)})
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        self.assertFalse(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["mismatches"], 1)

    def test_shadow_diff_skips_null_end_ns(self):
        ch = StubShadowCH([self._base_sample(end_ns=None)])
        tdb = StubShadowTDB({"0000000000000001": self._base_tdb_row(end_ns=BASE_NS + 123_456_789)})
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        self.assertTrue(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["matched"], 1)

    def test_shadow_diff_without_system_columns_still_checks_start_ns(self):
        ch = StubShadowCH([self._base_sample(end_ns=None)], columns=None)
        tdb = StubShadowTDB(
            {"0000000000000001": self._base_tdb_row(start_ns=BASE_NS + 123_456_789 + IST_SHIFT_NS)}
        )
        report = mig.run_shadow_diff(ch, tdb, tables=["spans"], sample_size=5)

        sample_ch_sql = [q for q in ch.queries if "ORDER BY start_time ASC, id ASC" in q][0]
        self.assertIn("toUnixTimestamp64Nano(toDateTime64(start_time, 9)) AS start_ns", sample_ch_sql)
        self.assertFalse(report["parity_ok"])
        self.assertEqual(report["checks"]["sample_point_lookups"]["mismatches"], 1)


class TestResumeUpgradeCursorGuardAndSpanTypeGating(unittest.TestCase):
    """Verify `--resume` fails closed on legacy offset-less cursors and resumes cleanly on UTC `Z` cursors."""

    def _make_sqlite_custom_ch(
        self, ch_ts_type: str, rows: Sequence[Dict[str, Any]]
    ) -> mig.ClickHouseClient:
        class SqliteCustomResumeCH(mig.ClickHouseClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")
                self.queries: List[str] = []
                self.conn = sqlite3.connect(":memory:")
                self.conn.row_factory = sqlite3.Row

                def ch_to_datetime64(lit: str, _scale: int, tz: str) -> int:
                    if tz != "UTC":
                        raise ValueError(f"expected UTC timezone, got {tz!r}")
                    ns = mig.parse_timestamp_to_signed_ns(lit)
                    if ns is None:
                        raise ValueError(f"invalid DateTime64 literal: {lit!r}")
                    return ns

                self.conn.create_function("toDateTime64", 3, ch_to_datetime64)
                self.conn.execute("CREATE TABLE `zoned_events` (`ts` INTEGER, `seq` INTEGER)")
                self.conn.executemany(
                    "INSERT INTO `zoned_events` (`ts`, `seq`) VALUES (?, ?)",
                    [(mig.parse_timestamp_to_signed_ns(r["ts"]), r["seq"]) for r in rows],
                )
                self.conn.commit()

            def close(self) -> None:
                self.conn.close()

            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                self.queries.append(sql)
                if "FROM system.columns" in sql:
                    return [
                        {"name": "ts", "type": ch_ts_type, "default_kind": ""},
                        {"name": "seq", "type": "UInt64", "default_kind": ""},
                    ]
                if "FROM system.tables" in sql:
                    return [{"sorting_key": "ts"}]
                if "FROM system.parts" in sql:
                    cnt = self.conn.execute("SELECT COUNT(*) FROM `zoned_events`").fetchone()[0]
                    return [{"partition_key": "all", "total_rows": cnt}]
                sqlite_sql = re.sub(r"\bFINAL\b", "", sql)
                out: List[Dict[str, Any]] = []
                for row in self.conn.execute(sqlite_sql).fetchall():
                    ts_iso = mig.format_ns_to_utc_ch_timestamp(row["ts"]).replace(" ", "T") + "Z"
                    out.append({"ts": ts_iso, "seq": row["seq"]})
                return out

        return SqliteCustomResumeCH()

    def _make_sqlite_spans_ch(
        self, ch_ts_type: Optional[str], rows: Sequence[Dict[str, Any]]
    ) -> mig.ClickHouseClient:
        class SqliteSpansResumeCH(mig.ClickHouseClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")
                self.queries: List[str] = []
                self.conn = sqlite3.connect(":memory:")
                self.conn.row_factory = sqlite3.Row

                def ch_to_datetime64(lit: str, _scale: int, tz: str) -> int:
                    if tz != "UTC":
                        raise ValueError(f"expected UTC timezone, got {tz!r}")
                    ns = mig.parse_timestamp_to_signed_ns(lit)
                    if ns is None:
                        raise ValueError(f"invalid DateTime64 literal: {lit!r}")
                    return ns

                self.conn.create_function("toDateTime64", 3, ch_to_datetime64)
                self.conn.execute(
                    "CREATE TABLE `spans` (`id` TEXT, `trace_id` TEXT, `start_time` INTEGER)"
                )
                self.conn.executemany(
                    "INSERT INTO `spans` (`id`, `trace_id`, `start_time`) VALUES (?, ?, ?)",
                    [
                        (r["id"], r["trace_id"], mig.parse_timestamp_to_signed_ns(r["start_time"]))
                        for r in rows
                    ],
                )
                self.conn.commit()

            def close(self) -> None:
                self.conn.close()

            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                self.queries.append(sql)
                if "FROM system.columns" in sql:
                    if ch_ts_type is None:
                        return []
                    return [
                        {"name": "id", "type": "String", "default_kind": ""},
                        {"name": "trace_id", "type": "String", "default_kind": ""},
                        {"name": "start_time", "type": ch_ts_type, "default_kind": ""},
                    ]
                if "FROM system.parts" in sql:
                    cnt = self.conn.execute("SELECT COUNT(*) FROM `spans`").fetchone()[0]
                    return [{"partition_key": "all", "total_rows": cnt}]
                sqlite_sql = re.sub(r"\bFINAL\b", "", sql)
                out: List[Dict[str, Any]] = []
                for row in self.conn.execute(sqlite_sql).fetchall():
                    ts_iso = (
                        mig.format_ns_to_utc_ch_timestamp(row["start_time"]).replace(" ", "T")
                        + "Z"
                    )
                    out.append(
                        {"id": row["id"], "trace_id": row["trace_id"], "start_time": ts_iso}
                    )
                return out

        return SqliteSpansResumeCH()

    def test_resume_refuses_base_format_offsetless_custom_cursor_for_east_and_west_zones(self):
        # Rows spanning UTC 00:00..04:00 (all inside the +05:30 and -08:00 offset windows).
        rows = [
            {"ts": f"2026-01-02T0{h}:00:00.123000000Z", "seq": h}
            for h in range(5)
        ]
        # Base-format journals wrote offset-less local wall-clock cursors after batch 0 (rows 0..1):
        # 01:00:00.123Z in Asia/Kolkata (+05:30) -> '2026-01-02 06:30:00.123'
        # 01:00:00.123Z in America/Los_Angeles (-08:00) -> '2026-01-01 17:00:00.123'
        cases = [
            ("DateTime64(3, 'Asia/Kolkata')", "2026-01-02 06:30:00.123"),
            ("DateTime64(3, 'America/Los_Angeles')", "2026-01-01 17:00:00.123"),
        ]
        for ch_ts_type, legacy_local_cursor in cases:
            with self.subTest(ch_ts_type=ch_ts_type, legacy_local_cursor=legacy_local_cursor):
                ch = self._make_sqlite_custom_ch(ch_ts_type, rows)
                ingested: List[Dict[str, Any]] = []

                class RecordingTDB(mig.TrajectDbClient):
                    def __init__(self) -> None:
                        super().__init__(base_url="http://127.0.0.1:4318")

                    def insert_custom_rows_jsoneachrow(
                        self,
                        table: str,
                        rows: Sequence[Dict[str, Any]],
                        idempotency_key: str,
                    ) -> Tuple[str, str]:
                        ingested.extend(dict(r) for r in rows)
                        return ("", "ok")

                tdb = RecordingTDB()
                try:
                    with tempfile.TemporaryDirectory() as td:
                        journal = mig.CheckpointJournal(Path(td) / "legacy_ckpt.sqlite")
                        try:
                            journal.bind_or_verify_scope("default", "", resume=False)
                            journal.upsert_partition("zoned_events", "all", len(rows), "in_progress")
                            legacy_cursor_json = json.dumps(
                                {"k": [legacy_local_cursor], "s": 1}, separators=(",", ":")
                            )
                            journal.record_batch(
                                "zoned_events",
                                "all",
                                0,
                                2,
                                "completed",
                                "sha-legacy-b0",
                                "idem-legacy-b0",
                                last_ts="",
                                last_id=legacy_cursor_json,
                            )
                            with self.assertRaises(ValueError) as ctx:
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=journal,
                                    tables=["zoned_events"],
                                    batch_size=2,
                                    workers=1,
                                    resume=True,
                                )
                            self.assertIn("--resume", str(ctx.exception))
                            self.assertIn("offset", str(ctx.exception).lower())
                        finally:
                            journal.close()
                finally:
                    ch.close()

                # Fail closed before any data page SELECT or TrajectDB write.
                page_queries = [q for q in ch.queries if q.startswith("SELECT * FROM")]
                self.assertEqual(page_queries, [])
                self.assertEqual(ingested, [])

    def test_resume_refuses_base_format_offsetless_spans_cursor_for_east_and_west_zones(self):
        rows = [
            {
                "id": f"000000000000000{h + 1}",
                "trace_id": "00000000000000000000000000000001",
                "start_time": f"2026-01-02T0{h}:00:00.123000000Z",
            }
            for h in range(5)
        ]
        cases: List[Tuple[Optional[str], str]] = [
            ("DateTime64(3, 'Asia/Kolkata')", "2026-01-02 06:30:00.123"),
            ("DateTime64(3, 'America/Los_Angeles')", "2026-01-01 17:00:00.123"),
            (None, "2026-01-02 06:30:00.123"),
        ]
        for ch_ts_type, legacy_last_ts in cases:
            with self.subTest(ch_ts_type=ch_ts_type, legacy_last_ts=legacy_last_ts):
                ch = self._make_sqlite_spans_ch(ch_ts_type, rows)
                ingested: List[Dict[str, Any]] = []

                class RecordingSpanTDB(mig.TrajectDbClient):
                    def __init__(self) -> None:
                        super().__init__(base_url="http://127.0.0.1:4318")

                    def ingest_spans_batch(
                        self, spans: Sequence[Dict[str, Any]], idempotency_key: str
                    ) -> Tuple[str, str]:
                        ingested.extend(dict(s) for s in spans)
                        return ("", "ok")

                tdb = RecordingSpanTDB()
                try:
                    with tempfile.TemporaryDirectory() as td:
                        journal = mig.CheckpointJournal(Path(td) / "legacy_spans.sqlite")
                        try:
                            journal.bind_or_verify_scope("default", "", resume=False)
                            journal.upsert_partition("spans", "all", len(rows), "in_progress")
                            journal.record_batch(
                                "spans",
                                "all",
                                0,
                                2,
                                "completed",
                                "sha-legacy-b0",
                                "idem-legacy-b0",
                                last_ts=legacy_last_ts,
                                last_id="0000000000000002",
                            )
                            with self.assertRaises(ValueError) as ctx:
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=journal,
                                    tables=["spans"],
                                    batch_size=2,
                                    workers=1,
                                    resume=True,
                                )
                            self.assertIn("--resume", str(ctx.exception))
                            self.assertIn("offset", str(ctx.exception).lower())
                        finally:
                            journal.close()
                finally:
                    ch.close()

                page_queries = [q for q in ch.queries if q.startswith("SELECT * FROM")]
                self.assertEqual(page_queries, [])
                self.assertEqual(ingested, [])

    def test_resume_succeeds_with_new_format_utc_z_cursors_for_custom_and_spans(self):
        # 1. Custom table (+05:30 and -08:00): crash on batch 2, verify stored cursor ends in 'Z', resume cleanly.
        custom_rows = [
            {"ts": f"2026-01-02T0{h}:00:00.123000000Z", "seq": h}
            for h in range(5)
        ]
        for ch_ts_type in ("DateTime64(3, 'Asia/Kolkata')", "DateTime64(3, 'America/Los_Angeles')"):
            with self.subTest(kind="custom", ch_ts_type=ch_ts_type):
                ch = self._make_sqlite_custom_ch(ch_ts_type, custom_rows)
                ingested: List[Dict[str, Any]] = []

                class FailOnceCustomTDB(mig.TrajectDbClient):
                    def __init__(self) -> None:
                        super().__init__(base_url="http://127.0.0.1:4318")
                        self.calls = 0

                    def insert_custom_rows_jsoneachrow(
                        self,
                        table: str,
                        rows: Sequence[Dict[str, Any]],
                        idempotency_key: str,
                    ) -> Tuple[str, str]:
                        self.calls += 1
                        if self.calls == 2:
                            raise RuntimeError("injected crash on batch 2")
                        ingested.extend(dict(r) for r in rows)
                        return ("", "ok")

                tdb = FailOnceCustomTDB()
                try:
                    with tempfile.TemporaryDirectory() as td:
                        ckpt_path = Path(td) / "new_custom.sqlite"
                        journal = mig.CheckpointJournal(ckpt_path)
                        try:
                            with self.assertRaisesRegex(RuntimeError, "injected crash"):
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=journal,
                                    tables=["zoned_events"],
                                    batch_size=2,
                                    workers=1,
                                    resume=False,
                                )
                            batch0 = journal.get_batch("zoned_events", "all", 0)
                            self.assertIsNotNone(batch0)
                            stored_cursor = json.loads(batch0[4])
                            self.assertTrue(stored_cursor["k"][0].endswith("Z"), stored_cursor)

                            report = mig.run_migration(
                                ch=ch,
                                tdb=tdb,
                                journal=journal,
                                tables=["zoned_events"],
                                batch_size=2,
                                workers=1,
                                resume=True,
                            )
                        finally:
                            journal.close()
                finally:
                    ch.close()

                self.assertEqual(report["rows_skipped"], 2)
                self.assertEqual(report["rows_migrated"], 3)
                self.assertEqual(
                    Counter((r["ts"], r["seq"]) for r in ingested),
                    Counter((r["ts"], r["seq"]) for r in custom_rows),
                )

        # 2. Spans table (+05:30): crash on batch 2, verify stored last_ts ends in 'Z', resume cleanly.
        span_rows = [
            {
                "id": f"000000000000000{h + 1}",
                "trace_id": "00000000000000000000000000000001",
                "start_time": f"2026-01-02T0{h}:00:00.123000000Z",
            }
            for h in range(5)
        ]
        ch_spans = self._make_sqlite_spans_ch("DateTime64(3, 'Asia/Kolkata')", span_rows)
        ingested_spans: List[Dict[str, Any]] = []

        class FailOnceSpanTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.calls = 0

            def ingest_spans_batch(
                self, spans: Sequence[Dict[str, Any]], idempotency_key: str
            ) -> Tuple[str, str]:
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("injected span crash on batch 2")
                ingested_spans.extend(dict(s) for s in spans)
                return ("", "ok")

        tdb_spans = FailOnceSpanTDB()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "new_spans.sqlite")
                try:
                    with self.assertRaisesRegex(RuntimeError, "injected span crash"):
                        mig.run_migration(
                            ch=ch_spans,
                            tdb=tdb_spans,
                            journal=journal,
                            tables=["spans"],
                            batch_size=2,
                            workers=1,
                            resume=False,
                        )
                    batch0 = journal.get_batch("spans", "all", 0)
                    self.assertIsNotNone(batch0)
                    self.assertTrue(batch0[3].endswith("Z"), batch0)

                    report = mig.run_migration(
                        ch=ch_spans,
                        tdb=tdb_spans,
                        journal=journal,
                        tables=["spans"],
                        batch_size=2,
                        workers=1,
                        resume=True,
                    )
                finally:
                    journal.close()
        finally:
            ch_spans.close()

        self.assertEqual(report["rows_skipped"], 2)
        self.assertEqual(report["rows_migrated"], 3)
        self.assertEqual(
            [(s["span_id"], s["start_ns"]) for s in ingested_spans],
            [
                (r["id"], mig.parse_timestamp_to_ns(r["start_time"]))
                for r in span_rows
            ],
        )

    def test_spans_non_datetime_start_time_column_is_not_wrapped_in_toDateTime64(self):
        captured: List[str] = []

        class StubCH(mig.ClickHouseClient):
            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                captured.append(sql)
                return []

        ch = StubCH("http://127.0.0.1:8123")

        captured.clear()
        ch.fetch_batch_keyset(
            table="spans",
            partition_mode="all",
            partition_key="all",
            batch_size=50,
            last_ts="1767312000000",
            last_id="000000000000000a",
            span_start_time_type="UInt64",
        )
        self.assertEqual(len(captured), 1)
        self.assertIn("(start_time, id) > (1767312000000, '000000000000000a')", captured[0])
        self.assertNotIn("toDateTime64", captured[0])

        captured.clear()
        ch.fetch_batch_keyset(
            table="spans",
            partition_mode="all",
            partition_key="all",
            batch_size=50,
            last_ts="2026-01-02 05:30:00.123",
            last_id="000000000000000a",
            span_start_time_type="String",
        )
        self.assertEqual(len(captured), 1)
        self.assertIn(
            "(start_time, id) > ('2026-01-02 05:30:00.123', '000000000000000a')", captured[0]
        )
        self.assertNotIn("toDateTime64", captured[0])

        # Direct DateTime64 cursor callers also fail closed on offset-less strings.
        with self.assertRaises(ValueError):
            ch.fetch_batch_keyset(
                table="spans",
                partition_mode="all",
                partition_key="all",
                batch_size=50,
                last_ts="2026-01-02 05:30:00.123",
                last_id="000000000000000a",
                span_start_time_type="DateTime64(3, 'Asia/Kolkata')",
            )
        with self.assertRaises(ValueError):
            mig._sql_literal_for_keyset("2026-01-02 05:30:00.123", "DateTime64(3, 'Asia/Kolkata')")

    def _make_sqlite_spans_date_partition_ch(
        self,
        ch_ts_type: Optional[str],
        rows: Sequence[Dict[str, Any]],
    ):
        class SqliteSpansDatePartitionCH(mig.ClickHouseClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")
                self.queries: List[str] = []
                self.conn = sqlite3.connect(":memory:")
                self.conn.row_factory = sqlite3.Row
                self.conn.create_function(
                    "toDateTime64",
                    3,
                    lambda s, _p, _tz: mig.parse_timestamp_to_signed_ns(str(s) + "Z"),
                )
                self.conn.create_function(
                    "toDate",
                    1,
                    lambda ns: mig.format_ns_to_utc_ch_timestamp(int(ns))[:10],
                )
                self.conn.create_function("toString", 1, lambda v: str(v))
                self.conn.execute(
                    "CREATE TABLE `spans` (`id` TEXT, `trace_id` TEXT, `start_time` INTEGER)"
                )
                self.conn.executemany(
                    "INSERT INTO `spans` (`id`, `trace_id`, `start_time`) VALUES (?, ?, ?)",
                    [
                        (r["id"], r["trace_id"], mig.parse_timestamp_to_signed_ns(r["start_time"]))
                        for r in rows
                    ],
                )
                self.conn.commit()

            def close(self) -> None:
                self.conn.close()

            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                self.queries.append(sql)
                if "FROM system.columns" in sql:
                    if ch_ts_type is None:
                        return []
                    return [
                        {"name": "id", "type": "String", "default_kind": ""},
                        {"name": "trace_id", "type": "String", "default_kind": ""},
                        {"name": "start_time", "type": ch_ts_type, "default_kind": ""},
                    ]
                if "FROM system.parts" in sql:
                    # Simulate Distributed/View/no-grant table -> fallback to date-partition mode.
                    return []
                sqlite_sql = re.sub(r"\bFINAL\b", "", sql).replace("count()", "COUNT(*)")
                if "GROUP BY partition_key" in sqlite_sql:
                    return [dict(r) for r in self.conn.execute(sqlite_sql).fetchall()]
                out: List[Dict[str, Any]] = []
                for row in self.conn.execute(sqlite_sql).fetchall():
                    ts_iso = (
                        mig.format_ns_to_utc_ch_timestamp(row["start_time"]).replace(" ", "T")
                        + "Z"
                    )
                    out.append(
                        {"id": row["id"], "trace_id": row["trace_id"], "start_time": ts_iso}
                    )
                return out

        return SqliteSpansDatePartitionCH()

    def test_resume_refuses_legacy_journal_for_spans_date_partition_mode_before_skip(self):
        # Rows straddling Asia/Kolkata (+05:30) day boundary:
        # 2026-01-02T19:00:00Z is UTC 2026-01-02, but Asia/Kolkata 2026-01-03 00:30:00!
        rows = [
            {
                "id": "0000000000000001",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T10:00:00.000000000Z",
            },
            {
                "id": "0000000000000002",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T19:00:00.000000000Z",
            },
            {
                "id": "0000000000000003",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-03T01:00:00.000000000Z",
            },
        ]
        for ch_ts_type in ("DateTime64(9)", "DateTime", None):
            with self.subTest(ch_ts_type=ch_ts_type):
                ch = self._make_sqlite_spans_date_partition_ch(ch_ts_type, rows)
                ingested: List[Dict[str, Any]] = []

                class RecordingSpanTDB(mig.TrajectDbClient):
                    def __init__(self) -> None:
                        super().__init__(base_url="http://127.0.0.1:4318")

                    def ingest_spans_batch(
                        self, spans: Sequence[Dict[str, Any]], idempotency_key: str
                    ) -> Tuple[str, str]:
                        ingested.extend(dict(s) for s in spans)
                        return ("", "ok")

                tdb = RecordingSpanTDB()
                try:
                    with tempfile.TemporaryDirectory() as td:
                        ckpt = Path(td) / "legacy_date_mode.sqlite"
                        journal = mig.CheckpointJournal(ckpt)
                        try:
                            # Seed an exact pre-UTC legacy journal: only ch_database & effective_cutoff_ts
                            # in checkpoint_meta (no timestamp_tz_mode), local day 2026-01-02 marked
                            # completed, and 2026-01-03 batch 0 failed (no completed cursor exists!).
                            journal._conn.execute(
                                "INSERT INTO checkpoint_meta (meta_key, meta_value) "
                                "VALUES ('ch_database', 'default'), ('effective_cutoff_ts', '')"
                            )
                            journal._conn.commit()
                            journal.upsert_partition("spans", "2026-01-02", 1, "completed")
                            journal.record_batch(
                                "spans",
                                "2026-01-03",
                                0,
                                0,
                                "failed",
                                "sha-fail",
                                "idem-fail",
                            )
                            self.assertFalse(journal.is_utc_journal())

                            with self.assertRaises(ValueError) as ctx:
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=journal,
                                    tables=["spans"],
                                    batch_size=10,
                                    workers=1,
                                    resume=True,
                                )
                            self.assertIn("--resume", str(ctx.exception))
                            self.assertIn("date-partition", str(ctx.exception))

                            # Direct migrate_partition call must also fail closed before is_partition_completed.
                            with self.assertRaises(ValueError):
                                mig.migrate_partition(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=journal,
                                    table="spans",
                                    partition_mode="date",
                                    partition_key="2026-01-02",
                                    total_rows=2,
                                    batch_size=10,
                                    resume=True,
                                    span_start_time_type=ch_ts_type or "",
                                )
                        finally:
                            journal.close()
                finally:
                    ch.close()

                page_queries = [q for q in ch.queries if q.startswith("SELECT * FROM")]
                self.assertEqual(page_queries, [])
                self.assertEqual(ingested, [])

    def test_resume_succeeds_for_new_utc_journal_in_spans_date_partition_mode(self):
        rows = [
            {
                "id": "0000000000000001",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T10:00:00.000000000Z",
            },
            {
                "id": "0000000000000002",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T19:00:00.000000000Z",
            },
            {
                "id": "0000000000000003",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-03T01:00:00.000000000Z",
            },
        ]
        ch = self._make_sqlite_spans_date_partition_ch("DateTime64(9)", rows)
        ingested: List[Dict[str, Any]] = []

        class FailDay2TDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.calls = 0

            def ingest_spans_batch(
                self, spans: Sequence[Dict[str, Any]], idempotency_key: str
            ) -> Tuple[str, str]:
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("injected crash on UTC day 2")
                ingested.extend(dict(s) for s in spans)
                return ("", "ok")

        tdb = FailDay2TDB()
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "utc_date_mode.sqlite"
                journal = mig.CheckpointJournal(ckpt)
                try:
                    with self.assertRaisesRegex(RuntimeError, "injected crash on UTC day 2"):
                        mig.run_migration(
                            ch=ch,
                            tdb=tdb,
                            journal=journal,
                            tables=["spans"],
                            batch_size=10,
                            workers=1,
                            resume=False,
                        )
                    self.assertTrue(journal.is_utc_journal())
                    self.assertTrue(journal.is_partition_completed("spans", "2026-01-02"))

                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["spans"],
                        batch_size=10,
                        workers=1,
                        resume=True,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["tables"]["spans"]["partition_mode"], "date")
        self.assertEqual(report["rows_skipped"], 2)
        self.assertEqual(report["rows_migrated"], 1)
        self.assertEqual(
            [(s["span_id"], s["start_ns"]) for s in ingested],
            [(r["id"], mig.parse_timestamp_to_ns(r["start_time"])) for r in rows],
        )

    def test_main_handles_resume_refusal_value_error_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            ckpt = Path(td) / "legacy_main.sqlite"
            orig = mig.run_migration

            def _raise_val_err(*_args: Any, **_kwargs: Any) -> Dict[str, Any]:
                raise ValueError("Cannot safely --resume table 'spans' in date-partition mode")

            mig.run_migration = _raise_val_err
            try:
                rc = mig.main(
                    [
                        "--ch-url",
                        "http://127.0.0.1:8123",
                        "--tdb-url",
                        "http://127.0.0.1:4318",
                        "--table",
                        "spans",
                        "--checkpoint-db",
                        str(ckpt),
                        "--resume",
                    ]
                )
            finally:
                mig.run_migration = orig
            self.assertEqual(rc, 1)

    def test_non_resume_restart_on_legacy_journal_clears_legacy_rows_even_if_discover_fails(self):
        # Simulate a legacy checkpoint DB with 2026-01-02 and 2026-01-03 marked completed under
        # a non-UTC server timezone. A non-resume restart fails BEFORE discovering/migrating any
        # partition (ClickHouse unreachable). Legacy completed rows MUST be cleared atomically
        # with stamping `utc_iso_v1`, so a subsequent `--resume` migrates every UTC day.
        rows = [
            {
                "id": "0000000000000001",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T10:00:00.000000000Z",
            },
            {
                "id": "0000000000000002",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T19:00:00.000000000Z",
            },
            {
                "id": "0000000000000003",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-03T01:00:00.000000000Z",
            },
        ]

        class UnreachableCH(mig.ClickHouseClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")

            def get_table_column_types(self, table: str) -> List[Tuple[str, str, str]]:
                return [("start_time", "DateTime64(9)", "")]

            def discover_partitions(
                self, table: str, effective_cutoff_ts: str = "", cutoff_ts_col: str = ""
            ) -> Tuple[str, List[Tuple[str, int]]]:
                raise RuntimeError("ClickHouse unreachable during discover_partitions")

        ch_ok = self._make_sqlite_spans_date_partition_ch("DateTime64(9)", rows)
        ingested: List[Dict[str, Any]] = []

        class RecordingSpanTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")

            def ingest_spans_batch(
                self, spans: Sequence[Dict[str, Any]], idempotency_key: str
            ) -> Tuple[str, str]:
                ingested.extend(dict(s) for s in spans)
                return ("", "ok")

        tdb = RecordingSpanTDB()
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "legacy_restart_discover_fail.sqlite"
                journal = mig.CheckpointJournal(ckpt)
                try:
                    journal._conn.execute(
                        "INSERT INTO checkpoint_meta (meta_key, meta_value) "
                        "VALUES ('ch_database', 'default'), ('effective_cutoff_ts', '')"
                    )
                    journal._conn.commit()
                    journal.upsert_partition("spans", "2026-01-02", 1, "completed")
                    journal.upsert_partition("spans", "2026-01-03", 1, "completed")
                    journal.record_batch(
                        "spans", "2026-01-02", 0, 1, "completed", "sha-leg", "idem-leg"
                    )

                    # 1. Non-resume restart fails at discover_partitions before any partition runs.
                    with self.assertRaisesRegex(RuntimeError, "ClickHouse unreachable"):
                        mig.run_migration(
                            ch=UnreachableCH(),
                            tdb=tdb,
                            journal=journal,
                            tables=["spans"],
                            batch_size=10,
                            workers=1,
                            resume=False,
                        )
                    self.assertTrue(journal.is_utc_journal())
                    self.assertFalse(journal.has_table_progress("spans"))
                    self.assertFalse(journal.is_partition_completed("spans", "2026-01-02"))
                    self.assertFalse(journal.is_partition_completed("spans", "2026-01-03"))

                    # 2. Subsequent --resume migrates every UTC day with zero legacy skips.
                    report = mig.run_migration(
                        ch=ch_ok,
                        tdb=tdb,
                        journal=journal,
                        tables=["spans"],
                        batch_size=10,
                        workers=1,
                        resume=True,
                    )
                finally:
                    journal.close()
        finally:
            ch_ok.close()

        self.assertEqual(report["rows_skipped"], 0)
        self.assertEqual(report["rows_migrated"], len(rows))
        self.assertEqual(
            [(s["span_id"], s["start_ns"]) for s in ingested],
            [(r["id"], mig.parse_timestamp_to_ns(r["start_time"])) for r in rows],
        )

    def test_non_resume_restart_interrupted_after_day1_does_not_skip_legacy_day2_on_resume(self):
        # Legacy DB had both 2026-01-02 and 2026-01-03 marked completed. Non-resume restart
        # migrates UTC 2026-01-02, crashes on UTC 2026-01-03. Subsequent --resume MUST skip only
        # the newly migrated UTC 2026-01-02 and MUST migrate all rows of UTC 2026-01-03.
        rows = [
            {
                "id": "0000000000000001",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T10:00:00.000000000Z",
            },
            {
                "id": "0000000000000002",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-02T19:00:00.000000000Z",
            },
            {
                "id": "0000000000000003",
                "trace_id": "00000000000000000000000000000001",
                "start_time": "2026-01-03T01:00:00.000000000Z",
            },
        ]
        ch = self._make_sqlite_spans_date_partition_ch("DateTime64(9)", rows)
        ingested: List[Dict[str, Any]] = []

        class FailOnSecondCallTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.calls = 0

            def ingest_spans_batch(
                self, spans: Sequence[Dict[str, Any]], idempotency_key: str
            ) -> Tuple[str, str]:
                self.calls += 1
                if self.calls == 2:
                    raise RuntimeError("injected crash on day 2")
                ingested.extend(dict(s) for s in spans)
                return ("", "ok")

        tdb = FailOnSecondCallTDB()
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "legacy_restart_mid_fail.sqlite"
                journal = mig.CheckpointJournal(ckpt)
                try:
                    journal._conn.execute(
                        "INSERT INTO checkpoint_meta (meta_key, meta_value) "
                        "VALUES ('ch_database', 'default'), ('effective_cutoff_ts', '')"
                    )
                    journal._conn.commit()
                    journal.upsert_partition("spans", "2026-01-02", 1, "completed")
                    journal.upsert_partition("spans", "2026-01-03", 1, "completed")

                    with self.assertRaisesRegex(RuntimeError, "injected crash on day 2"):
                        mig.run_migration(
                            ch=ch,
                            tdb=tdb,
                            journal=journal,
                            tables=["spans"],
                            batch_size=10,
                            workers=1,
                            resume=False,
                        )
                    self.assertTrue(journal.is_partition_completed("spans", "2026-01-02"))
                    self.assertFalse(journal.is_partition_completed("spans", "2026-01-03"))

                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["spans"],
                        batch_size=10,
                        workers=1,
                        resume=True,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["rows_skipped"], 2)
        self.assertEqual(report["rows_migrated"], 1)
        self.assertEqual(
            [(s["span_id"], s["start_ns"]) for s in ingested],
            [(r["id"], mig.parse_timestamp_to_ns(r["start_time"])) for r in rows],
        )


class TestHumanScoreMigrationPreservation(unittest.TestCase):
    def _make_score_ch(
        self,
        table_partitions: Dict[str, Dict[str, List[Dict[str, Any]]]],
    ) -> mig.ClickHouseClient:
        class FakeScoresCH(mig.ClickHouseClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")

            def discover_partitions(
                self,
                table: str,
                effective_cutoff_ts: str = "",
                cutoff_ts_col: str = "",
            ) -> Tuple[str, List[Tuple[str, int]]]:
                parts = table_partitions.get(table, {})
                return ("partition_id", [(pk, len(rows)) for pk, rows in parts.items()])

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
                custom_order_col_types: Optional[Dict[str, str]] = None,
                span_start_time_type: str = "",
            ) -> List[Dict[str, Any]]:
                rows = sorted(
                    table_partitions.get(table, {}).get(partition_key, []),
                    key=lambda r: str(r.get("id") or ""),
                )
                if last_id:
                    rows = [r for r in rows if str(r.get("id") or "") > last_id]
                return rows[:batch_size]

        return FakeScoresCH()

    def test_resume_after_partial_human_batch(self):
        expected_created_ns = 1_767_225_600_000_000_000  # 2026-01-01T00:00:00Z
        rows = [
            {
                "id": f"h_{i:04d}",
                "trace_id": "00000000000000000000000000001234",
                "span_id": "0000000000005678",
                "project_id": "p1",
                "name": "human_quality",
                "source": "human",
                "label": "good",
                "comment": f"note {i}",
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
                "is_deleted": 0,
            }
            for i in range(2000)
        ]
        ch = self._make_score_ch({"scores": {"20260101": rows}})
        stored: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
        gen_counter = 0

        class PartialFailTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.failed_once = False

            def query_sql(self, sql: str) -> List[Dict[str, Any]]:
                return []

            def put_scores_batch(
                self, scores: List[Dict[str, Any]], idempotency_key: str
            ) -> Dict[str, Any]:
                nonlocal gen_counter
                for idx, sc in enumerate(scores):
                    if not self.failed_once and idx == 1500:
                        self.failed_once = True
                        raise RuntimeError("injected failure after 1500 rows")
                    sid = str(sc.get("score_id") or "")
                    if not sid:
                        gen_counter += 1
                        sid = f"sc_gen_{gen_counter}"
                    key = (
                        str(sc.get("project_id") or ""),
                        str(sc.get("trace_id") or ""),
                        str(sc.get("span_id") or ""),
                        str(sc.get("name") or ""),
                        sid,
                    )
                    stored[key] = dict(sc)
                return {"accepted": len(scores)}

            def post_annotation(
                self, annotation: Dict[str, Any], idempotency_key: str
            ) -> Dict[str, Any]:
                nonlocal gen_counter
                if not self.failed_once and len(stored) >= 1500:
                    self.failed_once = True
                    raise RuntimeError("injected failure after 1500 rows")
                sid = str(annotation.get("annotation_id") or annotation.get("score_id") or "")
                if not sid:
                    gen_counter += 1
                    sid = f"ann_gen_{gen_counter}"
                # Real /api/v1/annotations ignores project_id and defaults created_ns to import time.
                key = (
                    "",
                    str(annotation.get("trace_id") or ""),
                    str(annotation.get("span_id") or ""),
                    str(annotation.get("name") or "annotation"),
                    sid,
                )
                stored[key] = dict(annotation, score_id=sid)
                return {"score_id": sid}

        tdb = PartialFailTDB()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "ckpt.sqlite"))
            try:
                with self.assertRaisesRegex(RuntimeError, "injected failure after 1500 rows"):
                    mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["scores"],
                        batch_size=2000,
                        workers=1,
                        resume=False,
                    )
                self.assertEqual(len(stored), 1500)

                report = mig.run_migration(
                    ch=ch,
                    tdb=tdb,
                    journal=journal,
                    tables=["scores"],
                    batch_size=2000,
                    workers=1,
                    resume=True,
                )
            finally:
                journal.close()

        self.assertEqual(report["status"], "ok")
        self.assertEqual(len(stored), 2000)
        for rec in stored.values():
            self.assertTrue(str(rec.get("score_id", "")).startswith("h_"), rec)
            self.assertEqual(rec.get("created_ns"), expected_created_ns)
            self.assertEqual(rec.get("source"), "HUMAN")
            self.assertEqual(rec.get("project_id"), "p1")

    def test_resume_old_journal(self):
        human_row = {
            "id": "h1",
            "trace_id": "00000000000000000000000000001234",
            "span_id": "0000000000005678",
            "project_id": "p1",
            "name": "human_quality",
            "source": "human",
            "label": "good",
            "created_at": "2026-01-01T00:00:00Z",
            "_version": 1,
            "is_deleted": 0,
        }
        eval_row = {
            "id": "e1",
            "trace_id": "00000000000000000000000000001234",
            "span_id": "0000000000005678",
            "project_id": "p1",
            "name": "faithfulness",
            "source": "llm_judge",
            "value_num": 0.9,
            "created_at": "2026-01-01T00:00:00Z",
            "_version": 1,
            "is_deleted": 0,
        }

        class RecordingTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.score_batches: List[Tuple[str, List[Dict[str, Any]]]] = []
                self.annotations: List[Tuple[str, Dict[str, Any]]] = []

            def put_scores_batch(
                self, scores: List[Dict[str, Any]], idempotency_key: str
            ) -> Dict[str, Any]:
                self.score_batches.append((idempotency_key, [dict(s) for s in scores]))
                return {"accepted": len(scores)}

            def post_annotation(
                self, annotation: Dict[str, Any], idempotency_key: str
            ) -> Dict[str, Any]:
                self.annotations.append((idempotency_key, dict(annotation)))
                return {"ok": True}

            def query_sql(self, sql: str) -> List[Dict[str, Any]]:
                return []

        # 1. Unfinished legacy batch holding a human row -> ValueError, nothing sent!
        for tbl in ("scores", "annotations"):
            for prev_status in ("in_progress", "failed"):
                with self.subTest(case="unfinished_human", table=tbl, status=prev_status):
                    ch = self._make_score_ch({tbl: {"20260101": [human_row]}})
                    tdb = RecordingTDB()
                    with tempfile.TemporaryDirectory() as td:
                        journal = mig.CheckpointJournal(str(Path(td) / "old_human.sqlite"))
                        try:
                            journal.bind_or_verify_scope("default", "", resume=False)
                            journal.upsert_partition(tbl, "20260101", 1, "in_progress")
                            journal.record_batch(
                                tbl,
                                "20260101",
                                0,
                                0,
                                prev_status,
                                "oldsha",
                                f"chmig:{tbl}:20260101:0:oldsha",
                            )
                            with self.assertRaises(ValueError):
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=journal,
                                    tables=[tbl],
                                    batch_size=10,
                                    workers=1,
                                    resume=True,
                                )
                        finally:
                            journal.close()
                    self.assertEqual(tdb.score_batches, [])
                    self.assertEqual(tdb.annotations, [])

        # 2. Unfinished legacy eval-only batch -> resumes cleanly!
        ch_eval = self._make_score_ch({"scores": {"20260101": [eval_row]}})
        tdb_eval = RecordingTDB()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "old_eval.sqlite"))
            try:
                journal.bind_or_verify_scope("default", "", resume=False)
                journal.upsert_partition("scores", "20260101", 1, "in_progress")
                journal.record_batch(
                    "scores",
                    "20260101",
                    0,
                    0,
                    "in_progress",
                    "oldsha",
                    "chmig:scores:20260101:0:oldsha",
                )
                report_eval = mig.run_migration(
                    ch=ch_eval,
                    tdb=tdb_eval,
                    journal=journal,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=True,
                )
            finally:
                journal.close()
        self.assertEqual(report_eval["status"], "ok")
        self.assertEqual(len(tdb_eval.score_batches), 1)
        self.assertTrue(tdb_eval.score_batches[0][0].startswith("chmig2:"))

        # 3. Spans-only legacy journal with two score partitions -> resumes cleanly!
        human_row_2 = dict(human_row, id="h2")
        ch_two = self._make_score_ch(
            {"scores": {"20260101": [human_row], "20260102": [human_row_2]}}
        )
        tdb_two = RecordingTDB()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "spans_only.sqlite"))
            try:
                journal.bind_or_verify_scope("default", "", resume=False)
                journal.upsert_partition("spans", "20260101", 5, "completed")
                journal.record_batch(
                    "spans",
                    "20260101",
                    0,
                    5,
                    "completed",
                    "spansha",
                    "chmig:spans:20260101:0:spansha",
                )
                report_two = mig.run_migration(
                    ch=ch_two,
                    tdb=tdb_two,
                    journal=journal,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=True,
                )
            finally:
                journal.close()
        self.assertEqual(report_two["status"], "ok")
        self.assertEqual(report_two["rows_migrated"], 2)
        self.assertEqual(len(tdb_two.score_batches), 2)
        self.assertTrue(all(k.startswith("chmig2:") for k, _ in tdb_two.score_batches))

        # 4. Completed legacy score batches -> warn once per table and report `legacy_batches`!
        ch_done = self._make_score_ch(
            {"scores": {"20260101": [human_row], "20260102": [human_row_2]}}
        )
        tdb_done = RecordingTDB()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "legacy_done.sqlite"))
            try:
                journal.bind_or_verify_scope("default", "", resume=False)
                journal.upsert_partition("scores", "20260101", 1, "completed")
                journal.record_batch(
                    "scores",
                    "20260101",
                    0,
                    1,
                    "completed",
                    "oldsha1",
                    "chmig:scores:20260101:0:oldsha1",
                )
                with self.assertLogs(mig.LOG, level="WARNING") as cm:
                    report_done = mig.run_migration(
                        ch=ch_done,
                        tdb=tdb_done,
                        journal=journal,
                        tables=["scores"],
                        batch_size=10,
                        workers=1,
                        resume=True,
                    )
            finally:
                journal.close()
        self.assertEqual(report_done["status"], "ok")
        self.assertEqual(report_done["tables"]["scores"]["legacy_batches"], 1)
        self.assertEqual(report_done["legacy_batches"], 1)
        legacy_warns = [m for m in cm.output if "chmig:" in m or "legacy" in m.lower()]
        self.assertEqual(len(legacy_warns), 1, cm.output)

        # 5. Resuming an unfinished legacy batch with a SMALLER `--batch-size` must STILL refuse
        #    once a human row is reached at a later offset (even on repeated `--resume` attempts!).
        ch_shrunk = self._make_score_ch({"scores": {"20260101": [eval_row, human_row]}})
        tdb_shrunk = RecordingTDB()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "shrunk_batch.sqlite"))
            try:
                journal.bind_or_verify_scope("default", "", resume=False)
                journal.upsert_partition("scores", "20260101", 2, "in_progress")
                journal.record_batch(
                    "scores",
                    "20260101",
                    0,
                    0,
                    "in_progress",
                    "oldsha2",
                    "chmig:scores:20260101:0:oldsha2",
                )
                with self.assertRaises(ValueError):
                    mig.run_migration(
                        ch=ch_shrunk,
                        tdb=tdb_shrunk,
                        journal=journal,
                        tables=["scores"],
                        batch_size=1,
                        workers=1,
                        resume=True,
                    )
                # Even after offset 0 (eval-only) wrote a chmig2: batch, a second --resume MUST
                # STILL refuse when offset 1 (human) is reached!
                with self.assertRaises(ValueError):
                    mig.run_migration(
                        ch=ch_shrunk,
                        tdb=tdb_shrunk,
                        journal=journal,
                        tables=["scores"],
                        batch_size=1,
                        workers=1,
                        resume=True,
                    )
            finally:
                journal.close()
        sent_human = [
            s
            for _, batch in tdb_shrunk.score_batches
            for s in batch
            if s.get("score_id") == "h1"
        ]
        self.assertEqual(sent_human, [])

    def test_human_mapping_fields(self):
        base = {
            "id": "ann_row_1",
            "trace_id": "0000000000000000000000000000abcd",
            "span_id": "000000000000ef01",
            "project_id": "p1",
            "created_at": "2026-01-01T00:00:00Z",
            "_version": 7,
        }

        # Annotator precedence: annotator > annotator_id > author > evaluator_version > "human"
        self.assertEqual(
            mig.map_clickhouse_annotation(
                {**base, "annotator": "a1", "annotator_id": "a2", "author": "a3", "evaluator_version": "e4"}
            )["evaluator_version"],
            "a1",
        )
        self.assertEqual(
            mig.map_clickhouse_annotation(
                {**base, "annotator_id": "a2", "author": "a3", "evaluator_version": "e4"}
            )["evaluator_version"],
            "a2",
        )
        self.assertEqual(
            mig.map_clickhouse_annotation(
                {**base, "author": "a3", "evaluator_version": "e4"}
            )["evaluator_version"],
            "a3",
        )
        self.assertEqual(
            mig.map_clickhouse_annotation({**base, "evaluator_version": "e4"})["evaluator_version"],
            "e4",
        )
        self.assertEqual(mig.map_clickhouse_annotation(base)["evaluator_version"], "human")

        # Blank name becomes "annotation"; metric_name used when earlier fields absent/blank
        self.assertEqual(mig.map_clickhouse_annotation({**base, "name": ""})["name"], "annotation")
        self.assertEqual(mig.map_clickhouse_annotation({**base, "name": "   "})["name"], "annotation")
        self.assertEqual(
            mig.map_clickhouse_annotation({**base, "name": "  ", "metric_name": "helpfulness"})["name"],
            "helpfulness",
        )

        # data_type=ANNOTATION classified as human (both live and deleted) and mapped to source="HUMAN"
        dt_live = {**base, "data_type": "ANNOTATION", "source": "annotation", "label": "good", "is_deleted": 0}
        dt_del = {**dt_live, "is_deleted": 1, "_version": 8}
        self.assertTrue(mig._is_human_score_row("scores", dt_live))
        self.assertTrue(mig._is_human_score_row("scores", dt_del))
        mapped_live = mig.map_clickhouse_annotation(dt_live)
        mapped_del = mig.map_clickhouse_annotation(dt_del)
        self.assertEqual(mapped_live["source"], "HUMAN")
        self.assertEqual(mapped_live["value_bool"], True)
        self.assertEqual(mapped_live["value_cat"], "good")
        self.assertEqual(mapped_live["score_id"], "ann_row_1")
        self.assertEqual(mapped_live["created_ns"], 1_767_225_600_000_000_000)

        # Equal live and deleted identity keys: (score_id, trace_id, span_id, name, project_id)
        key_fields = ("score_id", "trace_id", "span_id", "name", "project_id")
        self.assertEqual(
            tuple(mapped_live.get(k) for k in key_fields),
            tuple(mapped_del.get(k) for k in key_fields),
        )

        # Both delete flags: is_deleted=0 with _peerdb_is_deleted=1 MUST produce is_deleted=True
        peerdb_del = mig.map_clickhouse_annotation(
            {**base, "is_deleted": 0, "_peerdb_is_deleted": 1}
        )
        self.assertIs(peerdb_del["is_deleted"], True)
        self.assertIs(peerdb_del["_peerdb_is_deleted"], True)

        # Label boolean words vs row's own boolean, and raw `value` dropped when consumed
        neg = mig.map_clickhouse_annotation({**base, "label": "thumbs_down", "value_bool": True})
        self.assertIs(neg["value_bool"], False)
        own_bool = mig.map_clickhouse_annotation({**base, "label": "needs_review", "value_bool": False})
        self.assertIs(own_bool["value_bool"], False)
        raw_num = mig.map_clickhouse_annotation({**base, "value": "0.75"})
        self.assertAlmostEqual(raw_num["value_num"], 0.75)
        self.assertNotIn("value", raw_num)
        raw_cat = mig.map_clickhouse_annotation({**base, "value": "positive"})
        self.assertEqual(raw_cat["value_cat"], "positive")
        self.assertIs(raw_cat["value_bool"], True)
        self.assertNotIn("value", raw_cat)

        # Numeric 0 must NOT be treated as a name or annotator (matches v1.13.2 falsy fallback)
        zero_label_row = {
            **base,
            "label_id": 0,
            "metric_name": "helpfulness",
            "annotator_id": 0,
            "author": "alice",
        }
        self.assertEqual(mig.map_clickhouse_score(zero_label_row)["name"], "helpfulness")
        mapped_zero = mig.map_clickhouse_annotation(zero_label_row)
        self.assertEqual(mapped_zero["name"], "helpfulness")
        self.assertEqual(mapped_zero["evaluator_version"], "alice")

        # Server version precedence: version_ns -> _version/_peerdb_version -> updated_at
        ver_vs_updated = {
            **base,
            "_version": 8,
            "updated_at": "2026-01-01T12:00:00Z",
        }
        self.assertEqual(mig.map_clickhouse_score(ver_vs_updated)["version_ns"], 8)
        self.assertEqual(mig.map_clickhouse_annotation(ver_vs_updated)["version_ns"], 8)
        peerdb_vs_updated = {
            **{k: v for k, v in base.items() if k != "_version"},
            "_peerdb_version": 12,
            "updated_at": "2026-01-01T12:00:00Z",
        }
        self.assertEqual(mig.map_clickhouse_score(peerdb_vs_updated)["version_ns"], 12)
        explicit_vns = {
            **ver_vs_updated,
            "version_ns": 99,
        }
        self.assertEqual(mig.map_clickhouse_score(explicit_vns)["version_ns"], 99)
        updated_only = {
            **{k: v for k, v in base.items() if k != "_version"},
            "updated_at": "2026-01-01T00:00:00Z",
        }
        self.assertEqual(
            mig.map_clickhouse_score(updated_only)["version_ns"],
            1_767_225_600_000_000_000,
        )



class TestEmptyTraceScoreMigration(unittest.TestCase):
    """Verify score/annotation handling when trace_id and session_id are missing or all zeros."""

    @staticmethod
    def _make_ch(
        table_partitions: Dict[str, Dict[str, List[Dict[str, Any]]]],
    ) -> mig.ClickHouseClient:
        class FakeScoresCH(mig.ClickHouseClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:8123", database="default")

            def discover_partitions(
                self,
                table: str,
                effective_cutoff_ts: str = "",
                cutoff_ts_col: str = "",
            ) -> Tuple[str, List[Tuple[str, int]]]:
                parts = table_partitions.get(table, {})
                return ("partition_id", [(pk, len(rows)) for pk, rows in parts.items()])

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
                custom_order_col_types: Optional[Dict[str, str]] = None,
                span_start_time_type: str = "",
            ) -> List[Dict[str, Any]]:
                rows = sorted(
                    table_partitions.get(table, {}).get(partition_key, []),
                    key=lambda r: str(r.get("id") or ""),
                )
                if last_id:
                    rows = [r for r in rows if str(r.get("id") or "") > last_id]
                return rows[:batch_size]

        return FakeScoresCH()

    @staticmethod
    def _make_strict_tdb(
        initial_live_ids: Optional[Sequence[str]] = None,
        initial_zero_trace_ids: Optional[Sequence[str]] = None,
        fail_batch_once_at_offset: Optional[int] = None,
        fail_deleted_lookup_once_on_call: Optional[int] = None,
    ) -> mig.TrajectDbClient:
        """Fake target enforcing TrajectDB server validation rules for /api/v1/scores and /api/v1/annotations."""

        class StrictServerFakeTDB(mig.TrajectDbClient):
            def __init__(self) -> None:
                super().__init__(base_url="http://127.0.0.1:4318")
                self.score_batches: List[Tuple[str, List[Dict[str, Any]]]] = []
                self.annotations: List[Tuple[str, Dict[str, Any]]] = []
                self.sql_queries: List[str] = []
                self.zero_trace_queries: List[str] = []
                self.deleted_lookup_queries: List[str] = []
                self.live_scores: Dict[Tuple[str, str], Dict[str, Any]] = {}
                for sid in initial_live_ids or ():
                    self.live_scores[("00000000000000000000000000001234", sid)] = {
                        "score_id": sid,
                        "trace_id": "00000000000000000000000000001234",
                    }
                for sid in initial_zero_trace_ids or ():
                    self.live_scores[(mig.ZERO_TRACE_ID, sid)] = {
                        "score_id": sid,
                        "trace_id": mig.ZERO_TRACE_ID,
                    }
                self._failed_once = False
                self._failed_del_lookup_once = False

            def put_scores_batch(
                self, scores: List[Dict[str, Any]], idempotency_key: str
            ) -> Dict[str, Any]:
                if (
                    fail_batch_once_at_offset is not None
                    and not self._failed_once
                    and f":{fail_batch_once_at_offset}:" in idempotency_key
                ):
                    self._failed_once = True
                    raise RuntimeError("injected transient failure on batch")
                # Enforce server rule (src/model/eval.rs): reject entire batch if any row lacks trace_id & session_id
                for sc in scores:
                    has_trace = not mig._is_nil_or_zero_hex(sc.get("trace_id"))
                    sess = sc.get("session_id")
                    if sess is None or str(sess).strip() == "":
                        sess = sc.get("trace_session_id")
                    has_sess = not mig._is_nil_or_zero_hex(sess)
                    if not (has_trace or has_sess):
                        raise RuntimeError(
                            "TrajectDB POST /api/v1/scores HTTP 400: score missing trace_id (or session_id)"
                        )
                self.score_batches.append((idempotency_key, list(scores)))
                for sc in scores:
                    sid = str(sc.get("score_id") or "")
                    if not sid:
                        continue
                    has_trace = not mig._is_nil_or_zero_hex(sc.get("trace_id"))
                    if has_trace:
                        tid = str(sc.get("trace_id"))
                    else:
                        sess = sc.get("session_id") or sc.get("trace_session_id") or ""
                        tid = f"sess:{sess}"
                    # Match real server rule (src/model/eval.rs:912-921): checks is_deleted first
                    # if non-null, only falling back to _peerdb_is_deleted when is_deleted is null.
                    raw_del = sc.get("is_deleted")
                    if raw_del is None:
                        raw_del = sc.get("_peerdb_is_deleted")
                    is_del_srv = bool(mig.parse_flexible_bool(raw_del))
                    if is_del_srv:
                        self.live_scores.pop((tid, sid), None)
                    else:
                        self.live_scores[(tid, sid)] = dict(sc)
                return {"ingested": len(scores)}

            def post_annotation(
                self, annotation: Dict[str, Any], idempotency_key: str
            ) -> Dict[str, Any]:
                # Enforce server rule (src/server/routes.rs): reject empty trace_id
                tid = str(annotation.get("trace_id") or "").strip()
                if not tid:
                    raise RuntimeError(
                        "TrajectDB POST /api/v1/annotations HTTP 400: missing trace_id"
                    )
                self.annotations.append((idempotency_key, dict(annotation)))
                sid = str(annotation.get("annotation_id") or annotation.get("score_id") or "")
                if sid:
                    self.live_scores[(tid, sid)] = dict(annotation)
                return {"annotation_id": sid or "ann_gen"}

            def query_sql(self, sql: str) -> List[Dict[str, Any]]:
                self.sql_queries.append(sql)
                m_zt = re.search(
                    r"WHERE\s+trace_id\s*=\s*'([^']*)'(?:\s+AND\s+score_id\s*>\s*'((?:''|[^'])*)')?",
                    sql,
                    re.IGNORECASE,
                )
                if m_zt:
                    self.zero_trace_queries.append(sql)
                    target_tid = m_zt.group(1)
                    after_id = (
                        m_zt.group(2).replace("''", "'") if m_zt.group(2) is not None else ""
                    )
                    m_lim = re.search(r"LIMIT\s+(\d+)", sql, re.IGNORECASE)
                    lim = int(m_lim.group(1)) if m_lim else 1000
                    matched = sorted(
                        sid
                        for (tid, sid) in self.live_scores
                        if tid == target_tid and (not after_id or sid > after_id)
                    )
                    return [{"score_id": sid} for sid in matched[:lim]]
                m_in = re.search(
                    r"WHERE\s+score_id\s+IN\s*\((.*)\)",
                    sql,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_in:
                    self.deleted_lookup_queries.append(sql)
                    if (
                        fail_deleted_lookup_once_on_call is not None
                        and not self._failed_del_lookup_once
                        and len(self.deleted_lookup_queries) == fail_deleted_lookup_once_on_call
                    ):
                        self._failed_del_lookup_once = True
                        raise RuntimeError("injected failure during end-of-table deleted lookup")
                    literals = re.findall(r"'((?:''|[^'])*)'", m_in.group(1))
                    queried = [lit.replace("''", "'") for lit in literals]
                    live_any = {sid for (_, sid) in self.live_scores}
                    return [{"score_id": sid} for sid in queried if sid in live_any]
                return []

        return StrictServerFakeTDB()

    def test_has_trace_or_session_helper(self):
        self.assertFalse(mig._has_trace_or_session({}))
        self.assertFalse(mig._has_trace_or_session({"trace_id": None, "session_id": None}))
        self.assertFalse(mig._has_trace_or_session({"trace_id": "", "session_id": ""}))
        self.assertFalse(mig._has_trace_or_session({"trace_id": "0" * 32, "session_id": "0000"}))
        self.assertFalse(
            mig._has_trace_or_session(
                {"trace_id": "00000000-0000-0000-0000-000000000000", "session_id": ""}
            )
        )
        self.assertTrue(mig._has_trace_or_session({"trace_id": "0" * 31 + "1"}))
        self.assertTrue(mig._has_trace_or_session({"trace_id": "", "session_id": "sess_1"}))
        self.assertTrue(
            mig._has_trace_or_session({"trace_id": "0" * 32, "trace_session_id": "sess_2"})
        )

    def test_matrix_missing_trace_routes_counts_and_session_override(self):
        trace_variants: List[Tuple[str, Any]] = [
            ("null", None),
            ("empty", ""),
            ("zeros32", "0" * 32),
            ("nil_uuid", "00000000-0000-0000-0000-000000000000"),
        ]
        kind_variants: List[Tuple[str, Dict[str, Any], bool]] = [
            ("human", {"source": "human", "label": "good"}, True),
            ("only_annotator_id", {"annotator_id": "alice", "label": "good"}, True),
            ("source_annotator", {"source": "annotator", "label": "good"}, True),
            ("machine", {"source": "llm_judge", "value_num": 0.9}, False),
        ]
        delete_variants: List[Tuple[str, Dict[str, Any], bool]] = [
            ("live", {"is_deleted": 0, "_peerdb_is_deleted": 0}, False),
            ("is_deleted", {"is_deleted": 1, "_peerdb_is_deleted": 0}, True),
            ("peerdb_deleted", {"is_deleted": 0, "_peerdb_is_deleted": 1}, True),
        ]

        # 1. Without a session: verify exact route, counts, and status for every combination
        for t_label, t_val in trace_variants:
            for k_label, k_fields, is_human in kind_variants:
                for d_label, d_fields, is_del in delete_variants:
                    sid = f"row_{t_label}_{k_label}_{d_label}"
                    row: Dict[str, Any] = {
                        "id": sid,
                        "trace_id": t_val,
                        "name": "eval_metric",
                        "created_at": "2026-01-01T00:00:00Z",
                        "_version": 1,
                        **k_fields,
                        **d_fields,
                    }
                    ch = self._make_ch({"scores": {"20260101": [row]}})
                    tdb = self._make_strict_tdb()
                    with tempfile.TemporaryDirectory() as td:
                        journal = mig.CheckpointJournal(str(Path(td) / "ckpt.sqlite"))
                        try:
                            report = mig.run_migration(
                                ch=ch,
                                tdb=tdb,
                                journal=journal,
                                tables=["scores"],
                                batch_size=10,
                                workers=1,
                                resume=False,
                            )
                        finally:
                            journal.close()

                    ctx = f"trace={t_label} kind={k_label} del={d_label}"
                    if is_del:
                        self.assertEqual(len(tdb.score_batches), 0, ctx)
                        self.assertEqual(len(tdb.annotations), 0, ctx)
                        self.assertEqual(len(tdb.deleted_lookup_queries), 1, ctx)
                        self.assertEqual(report["rows_migrated"], 0, ctx)
                        self.assertEqual(report["left_out_deleted"], 1, ctx)
                        self.assertEqual(report["left_out_live"], 0, ctx)
                        self.assertEqual(report["zero_trace_annotations"], 0, ctx)
                        self.assertEqual(report["status"], "ok", ctx)
                    elif is_human:
                        self.assertEqual(len(tdb.score_batches), 0, ctx)
                        self.assertEqual(len(tdb.annotations), 1, ctx)
                        ann = tdb.annotations[0][1]
                        self.assertEqual(ann["trace_id"], "0" * 32, ctx)
                        self.assertEqual(ann["annotation_id"], sid, ctx)
                        if k_label == "only_annotator_id":
                            self.assertEqual(ann["annotator"], "alice", ctx)
                        self.assertEqual(report["rows_migrated"], 1, ctx)
                        self.assertEqual(report["left_out_deleted"], 0, ctx)
                        self.assertEqual(report["left_out_live"], 0, ctx)
                        self.assertEqual(report["zero_trace_annotations"], 1, ctx)
                        self.assertEqual(report["status"], "ok", ctx)
                    else:
                        self.assertEqual(len(tdb.score_batches), 0, ctx)
                        self.assertEqual(len(tdb.annotations), 0, ctx)
                        self.assertEqual(report["rows_migrated"], 0, ctx)
                        self.assertEqual(report["left_out_deleted"], 0, ctx)
                        self.assertEqual(report["left_out_live"], 1, ctx)
                        self.assertEqual(report["tables"]["scores"]["left_out_live"], 1, ctx)
                        self.assertEqual(report["status"], "incomplete", ctx)

                    # Deleted row whose score_id is ALREADY live in target -> left_out_live = 1, incomplete
                    if is_del:
                        tdb_live = self._make_strict_tdb(initial_live_ids=[sid])
                        with tempfile.TemporaryDirectory() as td:
                            journal = mig.CheckpointJournal(str(Path(td) / "ckpt_live.sqlite"))
                            try:
                                rep_live = mig.run_migration(
                                    ch=ch,
                                    tdb=tdb_live,
                                    journal=journal,
                                    tables=["scores"],
                                    batch_size=10,
                                    workers=1,
                                    resume=False,
                                )
                            finally:
                                journal.close()
                        self.assertEqual(len(tdb_live.score_batches), 0, ctx)
                        self.assertEqual(len(tdb_live.annotations), 0, ctx)
                        self.assertEqual(rep_live["rows_migrated"], 0, ctx)
                        self.assertEqual(rep_live["left_out_live"], 1, ctx)
                        self.assertEqual(rep_live["left_out_deleted"], 0, ctx)
                        self.assertEqual(rep_live["status"], "incomplete", ctx)

        # 2. With a session: EVERY combination is sent via /api/v1/scores
        session_rows: List[Dict[str, Any]] = []
        idx = 0
        for t_label, t_val in trace_variants:
            for k_label, k_fields, _ in kind_variants:
                for d_label, d_fields, _ in delete_variants:
                    idx += 1
                    session_rows.append(
                        {
                            "id": f"sess_{idx:03d}_{t_label}_{k_label}_{d_label}",
                            "trace_id": t_val,
                            "session_id": "sess_active_1",
                            "name": "eval_metric",
                            "created_at": "2026-01-01T00:00:00Z",
                            "_version": 1,
                            **k_fields,
                            **d_fields,
                        }
                    )
        ch_sess = self._make_ch({"scores": {"20260101": session_rows}})
        tdb_sess = self._make_strict_tdb()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "ckpt_sess.sqlite"))
            try:
                rep_sess = mig.run_migration(
                    ch=ch_sess,
                    tdb=tdb_sess,
                    journal=journal,
                    tables=["scores"],
                    batch_size=100,
                    workers=1,
                    resume=False,
                )
            finally:
                journal.close()
        sent_scores = [sc for _, batch in tdb_sess.score_batches for sc in batch]
        self.assertEqual(len(sent_scores), len(session_rows))
        self.assertEqual(len(tdb_sess.annotations), 0)
        self.assertEqual(rep_sess["rows_migrated"], len(session_rows))
        self.assertEqual(rep_sess["left_out_live"], 0)
        self.assertEqual(rep_sess["left_out_deleted"], 0)
        self.assertEqual(rep_sess["status"], "ok")

    def test_resume_after_all_deleted_first_batch_and_failed_second_batch(self):
        rows = [
            {
                "id": "r1",
                "trace_id": None,
                "name": "quality",
                "source": "human",
                "is_deleted": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
            },
            {
                "id": "r2",
                "trace_id": None,
                "name": "quality",
                "source": "llm_judge",
                "_peerdb_is_deleted": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
            },
            {
                "id": "r3",
                "trace_id": "00000000000000000000000000001234",
                "name": "quality",
                "source": "llm_judge",
                "value_num": 0.8,
                "is_deleted": 0,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
            },
            {
                "id": "r4",
                "trace_id": "00000000000000000000000000001234",
                "name": "quality",
                "source": "human",
                "label": "good",
                "is_deleted": 0,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
            },
        ]
        ch = self._make_ch({"scores": {"20260101": rows}})
        tdb = self._make_strict_tdb(fail_batch_once_at_offset=2)
        with tempfile.TemporaryDirectory() as td:
            db_path = str(Path(td) / "resume_deleted_batch1.sqlite")
            journal = mig.CheckpointJournal(db_path)
            try:
                # Run 1: batch 1 (r1, r2) completes with 0 sent rows and left_out_deleted=2;
                # batch 2 (r3, r4) fails once.
                with self.assertRaises(RuntimeError):
                    mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["scores"],
                        batch_size=2,
                        workers=1,
                        resume=False,
                    )
                # Critical invariant: batch 1 checkpoints.rows_migrated MUST stay 2 (next offset), NOT 0!
                b0 = journal.get_batch("scores", "20260101", 0)
                self.assertIsNotNone(b0)
                self.assertEqual(b0[0], "completed")
                self.assertEqual(b0[1], 2)
                self.assertEqual(journal.get_unresolved_deleted_no_trace_ids("scores"), ["r1", "r2"])
                self.assertEqual(len(tdb.deleted_lookup_queries), 0)

                # Run 2 (--resume): skips batch 1, advances to offset 2, stores r3 & r4, resolves deleted IDs once
                report = mig.run_migration(
                    ch=ch,
                    tdb=tdb,
                    journal=journal,
                    tables=["scores"],
                    batch_size=2,
                    workers=1,
                    resume=True,
                )
            finally:
                journal.close()

        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["rows_migrated"], 2)
        self.assertEqual(report["left_out_deleted"], 2)
        self.assertEqual(report["left_out_live"], 0)
        self.assertEqual(report["tables"]["scores"]["left_out_deleted"], 2)
        self.assertEqual(len(tdb.deleted_lookup_queries), 1)
        self.assertEqual(sorted(sid for (_, sid) in tdb.live_scores.keys()), ["r3", "r4"])

    def test_checkpoint_schema_migration_and_log_cap_20_ids(self):
        # 1. Existing checkpoint DB without left_out_live / left_out_deleted columns migrates cleanly
        with tempfile.TemporaryDirectory() as td:
            db_path = str(Path(td) / "legacy_schema.sqlite")
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE checkpoint_meta (meta_key TEXT PRIMARY KEY, meta_value TEXT NOT NULL);
                CREATE TABLE checkpoints (
                    table_name TEXT NOT NULL,
                    partition_key TEXT NOT NULL,
                    batch_offset INTEGER NOT NULL,
                    rows_migrated INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    sha256_batch TEXT NOT NULL DEFAULT '',
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    last_ts TEXT NOT NULL DEFAULT '',
                    last_id TEXT NOT NULL DEFAULT '',
                    error_message TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (table_name, partition_key, batch_offset)
                );
                CREATE TABLE partition_state (
                    table_name TEXT NOT NULL,
                    partition_key TEXT NOT NULL,
                    total_rows INTEGER NOT NULL DEFAULT 0,
                    rows_migrated INTEGER NOT NULL DEFAULT 0,
                    last_ts TEXT NOT NULL DEFAULT '',
                    last_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (table_name, partition_key)
                );
                INSERT INTO checkpoints
                    (table_name, partition_key, batch_offset, rows_migrated, status, updated_at)
                VALUES ('scores', '20260101', 0, 5, 'completed', '2026-01-01T00:00:00Z');
                """
            )
            conn.commit()
            conn.close()

            journal = mig.CheckpointJournal(db_path)
            try:
                self.assertEqual(journal.left_out_counts("scores"), (0, 0))
                journal.record_batch(
                    "scores",
                    "20260101",
                    5,
                    2,
                    "completed",
                    "sha",
                    "chmig2:scores:20260101:5:sha",
                    left_out_live=1,
                    left_out_deleted=1,
                )
                self.assertEqual(journal.left_out_counts("scores"), (1, 1))
            finally:
                journal.close()

        # 2. Batch with 25 left-out live rows logs first 20 IDs only
        many_rows = [
            {
                "id": f"m_{i:02d}",
                "trace_id": "",
                "name": "judge",
                "source": "llm_judge",
                "value_num": 0.5,
                "is_deleted": 0,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
            }
            for i in range(25)
        ]
        ch = self._make_ch({"scores": {"20260101": many_rows}})
        tdb = self._make_strict_tdb()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "log_cap.sqlite"))
            try:
                with self.assertLogs(mig.LOG, level="WARNING") as cm:
                    rep = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["scores"],
                        batch_size=50,
                        workers=1,
                        resume=False,
                    )
            finally:
                journal.close()
        self.assertEqual(rep["status"], "incomplete")
        self.assertEqual(rep["left_out_live"], 25)
        joined = "\n".join(cm.output)
        self.assertIn("m_00", joined)
        self.assertIn("m_19", joined)
        self.assertNotIn("m_20", joined)
        self.assertNotIn("m_24", joined)


    def test_repaired_human_rating_after_zero_trace_load_does_not_duplicate(self):
        # Run 1: load live human rating without trace -> stored under all-zero trace & reported in zero_trace_annotations
        row_v1 = {
            "id": "h_rep",
            "trace_id": "",
            "name": "human_quality",
            "source": "human",
            "label": "good",
            "created_at": "2026-01-01T00:00:00Z",
            "_version": 1,
            "is_deleted": 0,
        }
        tdb = self._make_strict_tdb()
        with tempfile.TemporaryDirectory() as td:
            journal1 = mig.CheckpointJournal(str(Path(td) / "ckpt1.sqlite"))
            try:
                with self.assertLogs(mig.LOG, level="WARNING") as cm:
                    rep1 = mig.run_migration(
                        ch=self._make_ch({"scores": {"20260101": [row_v1]}}),
                        tdb=tdb,
                        journal=journal1,
                        tables=["scores"],
                        batch_size=10,
                        workers=1,
                        resume=False,
                    )
            finally:
                journal1.close()
        self.assertEqual(rep1["status"], "ok")
        self.assertEqual(rep1["zero_trace_annotations"], 1)
        self.assertEqual(rep1["tables"]["scores"]["zero_trace_annotations"], 1)
        self.assertIn("h_rep", "\n".join(cm.output))
        self.assertEqual(list(tdb.live_scores.keys()), [(mig.ZERO_TRACE_ID, "h_rep")])

        # Run 2: repair h_rep with a real trace_id and run with new checkpoint DB -> MUST NOT duplicate or say ok!
        row_repaired = {**row_v1, "trace_id": "00000000000000000000000000001234", "_version": 2}
        with tempfile.TemporaryDirectory() as td:
            journal2 = mig.CheckpointJournal(str(Path(td) / "ckpt2.sqlite"))
            try:
                rep2 = mig.run_migration(
                    ch=self._make_ch({"scores": {"20260101": [row_repaired]}}),
                    tdb=tdb,
                    journal=journal2,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=False,
                )
            finally:
                journal2.close()
        self.assertEqual(rep2["status"], "incomplete")
        self.assertEqual(rep2["left_out_live"], 1)
        self.assertEqual(rep2["rows_migrated"], 0)
        self.assertEqual(len(tdb.score_batches), 0)
        self.assertEqual(list(tdb.live_scores.keys()), [(mig.ZERO_TRACE_ID, "h_rep")])

        # Run 3: deleted repaired h_rep with a real trace_id -> old zero-trace copy is still live -> incomplete!
        row_repaired_del = {**row_repaired, "is_deleted": 1, "_version": 3}
        with tempfile.TemporaryDirectory() as td:
            journal3 = mig.CheckpointJournal(str(Path(td) / "ckpt3.sqlite"))
            try:
                rep3 = mig.run_migration(
                    ch=self._make_ch({"scores": {"20260101": [row_repaired_del]}}),
                    tdb=tdb,
                    journal=journal3,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=False,
                )
            finally:
                journal3.close()
        self.assertEqual(rep3["status"], "incomplete")
        self.assertEqual(rep3["left_out_live"], 1)
        self.assertEqual(rep3["rows_migrated"], 0)

    def test_boolean_only_and_valueless_zero_trace_human_ratings(self):
        # Rows with ONLY output_bool (true/false) without trace -> sent with label "true"/"false"
        bool_rows = [
            {
                "id": "b_true",
                "trace_id": "",
                "name": "thumbs",
                "source": "human",
                "output_bool": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
                "is_deleted": 0,
            },
            {
                "id": "b_false",
                "trace_id": None,
                "name": "thumbs",
                "source": "human",
                "output_bool": 0,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
                "is_deleted": 0,
            },
        ]
        tdb = self._make_strict_tdb()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "bool.sqlite"))
            try:
                rep = mig.run_migration(
                    ch=self._make_ch({"scores": {"20260101": bool_rows}}),
                    tdb=tdb,
                    journal=journal,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=False,
                )
            finally:
                journal.close()
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["rows_migrated"], 2)
        self.assertEqual(rep["zero_trace_annotations"], 2)
        self.assertEqual(rep["left_out_live"], 0)
        by_id = {ann["annotation_id"]: ann for _, ann in tdb.annotations}
        self.assertEqual(by_id["b_true"]["label"], "true")
        self.assertEqual(by_id["b_true"]["trace_id"], mig.ZERO_TRACE_ID)
        self.assertEqual(by_id["b_false"]["label"], "false")
        self.assertEqual(by_id["b_false"]["trace_id"], mig.ZERO_TRACE_ID)

        # Row with NO value (only comment) and no trace -> left out in left_out_live, NOT sent empty
        empty_row = {
            "id": "b_empty",
            "trace_id": "",
            "name": "thumbs",
            "source": "human",
            "comment": "comment only",
            "created_at": "2026-01-01T00:00:00Z",
            "_version": 1,
            "is_deleted": 0,
        }
        tdb_empty = self._make_strict_tdb()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "empty_val.sqlite"))
            try:
                rep_empty = mig.run_migration(
                    ch=self._make_ch({"scores": {"20260101": [empty_row]}}),
                    tdb=tdb_empty,
                    journal=journal,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=False,
                )
            finally:
                journal.close()
        self.assertEqual(rep_empty["status"], "incomplete")
        self.assertEqual(rep_empty["rows_migrated"], 0)
        self.assertEqual(rep_empty["zero_trace_annotations"], 0)
        self.assertEqual(rep_empty["left_out_live"], 1)
        self.assertEqual(len(tdb_empty.annotations), 0)

    def test_deleted_lookup_once_per_table_across_many_batches_and_resumable(self):
        # 12 batches of size 2 (1 deleted no-trace + 1 good row per batch) -> 1 single table-level lookup!
        rows: List[Dict[str, Any]] = []
        for i in range(12):
            rows.append(
                {
                    "id": f"r_{i:02d}_a_del",
                    "trace_id": None,
                    "name": "quality",
                    "source": "llm_judge",
                    "is_deleted": 1,
                    "created_at": "2026-01-01T00:00:00Z",
                    "_version": 1,
                }
            )
            rows.append(
                {
                    "id": f"r_{i:02d}_b_ok",
                    "trace_id": "00000000000000000000000000001234",
                    "name": "quality",
                    "source": "llm_judge",
                    "value_num": 0.9,
                    "is_deleted": 0,
                    "created_at": "2026-01-01T00:00:00Z",
                    "_version": 1,
                }
            )
        tdb = self._make_strict_tdb()
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "many_batches.sqlite"))
            try:
                rep = mig.run_migration(
                    ch=self._make_ch({"scores": {"20260101": rows}}),
                    tdb=tdb,
                    journal=journal,
                    tables=["scores"],
                    batch_size=2,
                    workers=1,
                    resume=False,
                )
            finally:
                journal.close()
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["batches_completed"], 12)
        self.assertEqual(rep["rows_migrated"], 12)
        self.assertEqual(rep["left_out_deleted"], 12)
        self.assertEqual(rep["left_out_live"], 0)
        self.assertEqual(len(tdb.deleted_lookup_queries), 1)

        # Resumable chunked end-of-table lookup: fail on chunk 2 of 2, then --resume finishes ONLY chunk 2
        del_rows = [
            {
                "id": f"d_{i:02d}",
                "trace_id": "",
                "name": "quality",
                "source": "human",
                "is_deleted": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "_version": 1,
            }
            for i in range(4)
        ]
        tdb_chunk = self._make_strict_tdb(fail_deleted_lookup_once_on_call=2)
        orig_chunk = mig.DELETED_LOOKUP_CHUNK_SIZE
        mig.DELETED_LOOKUP_CHUNK_SIZE = 2
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(str(Path(td) / "chunk_resume.sqlite"))
                try:
                    with self.assertRaises(RuntimeError):
                        mig.run_migration(
                            ch=self._make_ch({"scores": {"20260101": del_rows}}),
                            tdb=tdb_chunk,
                            journal=journal,
                            tables=["scores"],
                            batch_size=1,
                            workers=1,
                            resume=False,
                        )
                    # Chunk 1 already committed resolved; only chunk 2 remains unresolved
                    self.assertEqual(
                        journal.get_unresolved_deleted_no_trace_ids("scores"),
                        ["d_02", "d_03"],
                    )
                    rep_res = mig.run_migration(
                        ch=self._make_ch({"scores": {"20260101": del_rows}}),
                        tdb=tdb_chunk,
                        journal=journal,
                        tables=["scores"],
                        batch_size=1,
                        workers=1,
                        resume=True,
                    )
                finally:
                    journal.close()
        finally:
            mig.DELETED_LOOKUP_CHUNK_SIZE = orig_chunk
        self.assertEqual(rep_res["status"], "ok")
        self.assertEqual(rep_res["left_out_deleted"], 4)
        self.assertEqual(rep_res["left_out_live"], 0)
        # 2 calls in run 1 (chunk 1 ok, chunk 2 failed) + 1 call in run 2 (chunk 2 ok) = 3 total
        self.assertEqual(len(tdb_chunk.deleted_lookup_queries), 3)

    def test_machine_score_peerdb_is_deleted_overrides_zero_is_deleted(self):
        # Real server checks is_deleted first if non-null; migrator MUST set is_deleted=True when
        # is_deleted=0 and _peerdb_is_deleted=1 on machine scores just like human rows.
        row_trace = {
            "id": "m_peerdb_del",
            "trace_id": "00000000000000000000000000001234",
            "name": "faithfulness",
            "source": "llm_judge",
            "value_num": 0.7,
            "is_deleted": 0,
            "_peerdb_is_deleted": 1,
            "created_at": "2026-01-01T00:00:00Z",
            "_version": 2,
        }
        mapped = mig.map_clickhouse_score(row_trace)
        self.assertIs(mapped["is_deleted"], True)
        self.assertIs(mapped["_peerdb_is_deleted"], True)

        tdb = self._make_strict_tdb(initial_live_ids=["m_peerdb_del"])
        with tempfile.TemporaryDirectory() as td:
            journal = mig.CheckpointJournal(str(Path(td) / "peerdb_del.sqlite"))
            try:
                rep = mig.run_migration(
                    ch=self._make_ch({"scores": {"20260101": [row_trace]}}),
                    tdb=tdb,
                    journal=journal,
                    tables=["scores"],
                    batch_size=10,
                    workers=1,
                    resume=False,
                )
            finally:
                journal.close()
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["rows_migrated"], 1)
        self.assertEqual(len(tdb.live_scores), 0)


if __name__ == "__main__":
    unittest.main()
