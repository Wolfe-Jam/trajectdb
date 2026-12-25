"""Live real-client wire-protocol compatibility tests against a running TrajectDB server.

Exercises:
1. clickhouse-connect (connect, SELECT 1, system.settings, CREATE/INSERT/query/query_df, UInt64 max)
2. psycopg 3 (legacy table COPY FROM STDIN, $1::int4[], $1::text[], = ANY($1), col + $1, DateTime64(9))
3. SQLAlchemy 2 + psycopg (inspect(engine), get_table_names, get_columns without hstore errors)
4. asyncpg ($1::int4[], $1::text[], = ANY($1), col + $1, WHERE score > $1 * 2)

Each test skips cleanly when its optional third-party client package is not installed, and fails
if the package is installed and any wire compatibility check regresses. Set
`TRAJECTDB_REQUIRE_WIRE_CLIENTS=1` to fail instead of skipping when any client package is missing.
"""

import asyncio
import importlib
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _find_binary() -> str | None:
    env_bin = os.environ.get("TRAJECTDB_BIN")
    if env_bin and os.path.exists(env_bin):
        return env_bin
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    for rel in ("target/release/trajectdb", "target/debug/trajectdb"):
        cand = os.path.join(repo_root, rel)
        if os.path.exists(cand):
            return cand
    return None


def _require_module(mod_name: str):
    try:
        return importlib.import_module(mod_name)
    except ImportError as exc:
        if os.environ.get("TRAJECTDB_REQUIRE_WIRE_CLIENTS") == "1":
            raise AssertionError(f"Required wire client module '{mod_name}' is not installed") from exc
        raise unittest.SkipTest(f"optional client module '{mod_name}' not installed") from exc


class WireClientCompatTests(unittest.TestCase):
    proc: subprocess.Popen | None = None
    data_dir: str | None = None
    http_port: int = 0
    pg_port: int = 0

    @classmethod
    def setUpClass(cls) -> None:
        bin_path = _find_binary()
        if not bin_path:
            if os.environ.get("TRAJECTDB_REQUIRE_WIRE_CLIENTS") == "1":
                raise AssertionError("trajectdb binary not found (set TRAJECTDB_BIN)")
            raise unittest.SkipTest("trajectdb binary not built; set TRAJECTDB_BIN to run")

        cls.data_dir = tempfile.mkdtemp(prefix="tdb_py_wire_compat_")
        cls.http_port = _free_port()
        cls.pg_port = _free_port()
        cls.proc = subprocess.Popen(
            [
                bin_path,
                "serve",
                "--data",
                cls.data_dir,
                "--bind",
                f"127.0.0.1:{cls.http_port}",
                "--pg-bind",
                f"127.0.0.1:{cls.pg_port}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 20.0
        ready = False
        while time.time() < deadline:
            if cls.proc.poll() is not None:
                out, err = cls.proc.communicate(timeout=5)
                raise RuntimeError(f"trajectdb exited early: stdout={out}\nstderr={err}")
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{cls.http_port}/healthz", timeout=1.0
                ) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.1)
        if not ready:
            cls.tearDownClass()
            raise RuntimeError("trajectdb server did not become healthy in time")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.proc is not None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=5)
            if cls.proc.stdout is not None:
                cls.proc.stdout.close()
            if cls.proc.stderr is not None:
                cls.proc.stderr.close()
            cls.proc = None
        if cls.data_dir is not None:
            shutil.rmtree(cls.data_dir, ignore_errors=True)
            cls.data_dir = None

    def test_clickhouse_connect_queries_inserts_and_query_df(self) -> None:
        clickhouse_connect = _require_module("clickhouse_connect")
        client = clickhouse_connect.get_client(
            host="127.0.0.1",
            port=self.http_port,
            username="default",
            password="",
        )
        try:
            # Default connect + SELECT 1 + system.settings readonly numeric column
            res = client.query("SELECT 1 AS ok")
            self.assertEqual(res.result_rows, [(1,)])

            settings_res = client.query(
                "SELECT name, value, readonly FROM system.settings WHERE name = 'readonly'"
            )
            self.assertEqual(len(settings_res.result_rows), 1)
            self.assertEqual(settings_res.result_rows[0][0], "readonly")
            self.assertEqual(int(settings_res.result_rows[0][2]), 0)

            # Create custom table, insert rows, query back, and query_df
            client.command(
                "CREATE TABLE ch_connect_e2e (id UInt64, label String, score Float64) "
                "ENGINE = MergeTree() ORDER BY id"
            )
            client.insert(
                "ch_connect_e2e",
                [
                    [1, "alpha", 1.5],
                    [2, "beta", 2.75],
                    [18446744073709551615, "u64max", 9.0],
                ],
                column_names=["id", "label", "score"],
            )
            q = client.query("SELECT id, label, score FROM ch_connect_e2e ORDER BY score")
            self.assertEqual(len(q.result_rows), 3)
            self.assertEqual(q.result_rows[0], (1, "alpha", 1.5))
            self.assertEqual(q.result_rows[1], (2, "beta", 2.75))
            self.assertEqual(q.result_rows[2][0], 18446744073709551615)
            self.assertEqual(q.result_rows[2][1], "u64max")

            try:
                import pandas  # noqa: F401
            except ImportError:
                pass
            else:
                df = client.query_df(
                    "SELECT id, label, score FROM ch_connect_e2e WHERE id <= 2 ORDER BY id"
                )
                self.assertEqual(list(df["label"]), ["alpha", "beta"])
                self.assertEqual(list(df["score"]), [1.5, 2.75])
        finally:
            client.close()

    def test_clickhouse_connect_large_native_result(self) -> None:
        clickhouse_connect = _require_module("clickhouse_connect")
        client = clickhouse_connect.get_client(
            host="127.0.0.1",
            port=self.http_port,
            username="default",
            password="",
        )
        try:
            client.command(
                "CREATE TABLE ch_connect_large (id Int64, label String) "
                "ENGINE = MergeTree() ORDER BY id"
            )
            rows = [[i, f"row-{i:04d}"] for i in range(1100)]
            client.insert("ch_connect_large", rows, column_names=["id", "label"])

            small = client.query(
                "SELECT id, label FROM ch_connect_large ORDER BY id LIMIT 10"
            )
            self.assertEqual(
                small.result_rows, [(i, f"row-{i:04d}") for i in range(10)]
            )

            full = client.query("SELECT id, label FROM ch_connect_large ORDER BY id")
            self.assertEqual(
                full.result_rows, [(i, f"row-{i:04d}") for i in range(1100)]
            )
        finally:
            client.close()

    def test_psycopg_copy_from_stdin_arrays_and_datetime64(self) -> None:
        psycopg = _require_module("psycopg")
        pg_url = f"postgresql://trajectdb@127.0.0.1:{self.pg_port}/trajectdb"
        with psycopg.connect(pg_url, autocommit=True) as conn:
            with conn.cursor() as cur:
                # 1. Legacy relational table COPY FROM STDIN
                cur.execute("CREATE TABLE copy_repro (id INT PRIMARY KEY, label TEXT)")
                cur.execute("INSERT INTO copy_repro VALUES (99, 'positive-control')")
                with cur.copy("COPY copy_repro FROM STDIN") as copy:
                    copy.write("1\tone\n2\ttwo\n")
                cur.execute("SELECT count(*), min(id), max(id) FROM copy_repro")
                self.assertEqual(cur.fetchone(), (3, 1, 99))

                # 2. Array casts, = ANY($1), and arithmetic params
                cur.execute(
                    "CREATE TABLE py_arr_t (id Int32, score Float64, tag String) "
                    "ENGINE = MergeTree() ORDER BY id"
                )
                cur.execute(
                    "INSERT INTO py_arr_t VALUES (1, 1.5, 'a'), (2, 2.5, 'b'), (3, 3.5, 'c')"
                )
                cur.execute("SELECT %s::int4[]", ([1, 3],))
                self.assertEqual(cur.fetchone()[0], [1, 3])
                cur.execute("SELECT %s::text[]", (["x", "y"],))
                self.assertEqual(cur.fetchone()[0], ["x", "y"])
                cur.execute("SELECT id FROM py_arr_t WHERE id = ANY(%s) ORDER BY id", ([1, 3],))
                self.assertEqual(cur.fetchall(), [(1,), (3,)])
                cur.execute("SELECT id + %s FROM py_arr_t WHERE id = 2", (10,))
                self.assertEqual(cur.fetchone(), (12,))
                cur.execute(
                    "SELECT id FROM py_arr_t WHERE score > %s * 2 ORDER BY id",
                    (1.0,),
                )
                self.assertEqual(cur.fetchall(), [(2,), (3,)])

                # 3. DateTime64(9) text decoding without microsecond overflow
                cur.execute(
                    "CREATE TABLE py_dt9 (id Int64, ts DateTime64(9)) "
                    "ENGINE = MergeTree() ORDER BY id"
                )
                cur.execute(
                    "INSERT INTO py_dt9 VALUES (1, '2026-01-02 03:04:05.123456789')"
                )
                cur.execute("SELECT id, ts FROM py_dt9 WHERE id = 1")
                row = cur.fetchone()
                self.assertEqual(row[0], 1)
                self.assertEqual(row[1].microsecond, 123456)

    def test_sqlalchemy_reflection_without_hstore_error(self) -> None:
        _require_module("psycopg")
        sqlalchemy = _require_module("sqlalchemy")
        engine = sqlalchemy.create_engine(
            f"postgresql+psycopg://trajectdb@127.0.0.1:{self.pg_port}/trajectdb"
        )
        try:
            with engine.begin() as conn:
                conn.exec_driver_sql(
                    "CREATE TABLE reflection_repro (id INT PRIMARY KEY, label TEXT)"
                )
                conn.exec_driver_sql("INSERT INTO reflection_repro VALUES (1, 'ok')")
            insp = sqlalchemy.inspect(engine)
            tables = insp.get_table_names(schema="public")
            self.assertIn("reflection_repro", tables)
            cols = [c["name"] for c in insp.get_columns("reflection_repro", schema="public")]
            self.assertEqual(cols, ["id", "label"])
        finally:
            engine.dispose()

    def test_asyncpg_array_params_any_and_arithmetic(self) -> None:
        asyncpg = _require_module("asyncpg")

        async def _run() -> None:
            conn = await asyncpg.connect(
                host="127.0.0.1",
                port=self.pg_port,
                user="trajectdb",
                database="trajectdb",
            )
            try:
                await conn.execute(
                    "CREATE TABLE asyncpg_t (id Int32, score Float64, label String) "
                    "ENGINE = MergeTree() ORDER BY id"
                )
                await conn.execute(
                    "INSERT INTO asyncpg_t VALUES (1, 1.5, 'a'), (2, 2.5, 'b'), (3, 3.5, 'c')"
                )
                self.assertEqual(await conn.fetchval("SELECT $1::int4[]", [10, 20]), [10, 20])
                self.assertEqual(await conn.fetchval("SELECT $1::text[]", ["p", "q"]), ["p", "q"])
                rows = await conn.fetch(
                    "SELECT id FROM asyncpg_t WHERE id = ANY($1) ORDER BY id",
                    [1, 3],
                )
                self.assertEqual([r["id"] for r in rows], [1, 3])
                plus = await conn.fetchval(
                    "SELECT id + $1 FROM asyncpg_t WHERE id = 2",
                    10,
                )
                self.assertEqual(plus, 12)
                flt_rows = await conn.fetch(
                    "SELECT id FROM asyncpg_t WHERE score > $1 * 2 ORDER BY id",
                    1.0,
                )
                self.assertEqual([r["id"] for r in flt_rows], [2, 3])
            finally:
                await conn.close()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
