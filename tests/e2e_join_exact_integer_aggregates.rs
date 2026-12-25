//! End-to-end tests verifying exact integer aggregates (`sum`, `sumIf`, `avg`, `avgIf`,
//! `min`, `max`, `minIf`, `maxIf`, both ungrouped and grouped) over `JOIN`s across
//! `UInt64`, `Int64`, and `Int128` columns with values above `2^53` (and sums/values above
//! `i64::MAX`), in both memtable and flushed segments, over HTTP `TSVWithNamesAndTypes`,
//! HTTP `JSON`, HTTP `Native`, and ClickHouse Native TCP.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::SpanId;
use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
use trajectdb::query::parser::parse_query;
use trajectdb::server::clickhouse_tcp::{
    decode_http_native_blocks, read_ch_string, read_varint, spawn_clickhouse_tcp_server,
    write_ch_string, write_varint,
};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_join_exact_int_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    out
}

fn http_query(addr: &str, sql: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let body = sql.as_bytes();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let is_chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };
    (status, body)
}

fn query_tsv_with_types(addr: &str, sql: &str) -> (Vec<String>, Vec<String>, Vec<Vec<String>>) {
    let full = format!("{sql} FORMAT TSVWithNamesAndTypes");
    let (status, body) = http_query(addr, &full);
    let text = String::from_utf8(body).expect("utf8 tsv");
    assert_eq!(status, 200, "TSVWithNamesAndTypes failed for {sql}: {text}");
    let mut lines = text.lines();
    let names: Vec<String> = lines
        .next()
        .expect("names line")
        .split('\t')
        .map(str::to_string)
        .collect();
    let types: Vec<String> = lines
        .next()
        .expect("types line")
        .split('\t')
        .map(str::to_string)
        .collect();
    let rows: Vec<Vec<String>> = lines
        .map(|l| l.split('\t').map(str::to_string).collect())
        .collect();
    (names, types, rows)
}

type HttpJsonQueryResult = (Vec<(String, String)>, Vec<BTreeMap<String, JsonValue>>);

fn query_http_json(addr: &str, sql: &str) -> HttpJsonQueryResult {
    let full = format!("{sql} FORMAT JSON");
    let (status, body) = http_query(addr, &full);
    let text = String::from_utf8(body).expect("utf8 json");
    assert_eq!(status, 200, "JSON failed for {sql}: {text}");
    let root = json::parse(&text).expect("parse json");
    let meta: Vec<(String, String)> = root
        .get("meta")
        .and_then(JsonValue::as_array)
        .expect("meta array")
        .iter()
        .map(|m| {
            (
                m.get("name").and_then(JsonValue::as_str).unwrap().to_string(),
                m.get("type").and_then(JsonValue::as_str).unwrap().to_string(),
            )
        })
        .collect();
    let data: Vec<BTreeMap<String, JsonValue>> = root
        .get("data")
        .and_then(JsonValue::as_array)
        .expect("data array")
        .iter()
        .map(|r| r.as_object().expect("row object").clone())
        .collect();
    (meta, data)
}

fn json_cell_exact_str(v: &JsonValue) -> String {
    match v {
        JsonValue::Int(i) => i.to_string(),
        JsonValue::String(s) => s.clone(),
        JsonValue::Float(f) => f.to_string(),
        JsonValue::Null => "NULL".into(),
        other => other.to_canonical_string(),
    }
}

struct NativeTcpBlock {
    columns: Vec<(String, String)>,
    rows: Vec<Vec<String>>,
}

struct MinimalNativeTcpClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    used_rev: u64,
}

impl MinimalNativeTcpClient {
    fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect native tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = BufWriter::new(stream);
        let client_rev = 54405u64;

        write_varint(&mut writer, 0).unwrap(); // Client::Hello
        write_ch_string(&mut writer, "join-exact-int-test").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, client_rev).unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "").unwrap();
        writer.flush().unwrap();

        let pkt = read_varint(&mut reader).expect("server hello pkt");
        if pkt == 2 {
            let mut cbuf = [0u8; 4];
            reader.read_exact(&mut cbuf).unwrap();
            let code = i32::from_le_bytes(cbuf);
            let name = read_ch_string(&mut reader, 64 * 1024).unwrap();
            let msg = read_ch_string(&mut reader, 64 * 1024).unwrap();
            panic!("Native TCP Hello exception {code} ({name}): {msg}");
        }
        assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
        let _server_name = read_ch_string(&mut reader, 4096).unwrap();
        let _major = read_varint(&mut reader).unwrap();
        let _minor = read_varint(&mut reader).unwrap();
        let server_rev = read_varint(&mut reader).unwrap();
        let used_rev = client_rev.min(server_rev);
        if used_rev >= 54058 {
            let _tz = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54372 {
            let _display = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54401 {
            let _patch = read_varint(&mut reader).unwrap();
        }
        Self {
            reader,
            writer,
            used_rev,
        }
    }

    fn select(&mut self, sql: &str) -> (Vec<(String, String)>, Vec<Vec<String>>) {
        let rev = self.used_rev;
        write_varint(&mut self.writer, 1).unwrap(); // Client::Query
        write_ch_string(&mut self.writer, "q-exact-int").unwrap();
        if rev >= 54032 {
            self.writer.write_all(&[1u8]).unwrap(); // INITIAL_QUERY
            write_ch_string(&mut self.writer, "tester").unwrap();
            write_ch_string(&mut self.writer, "q-exact-int").unwrap();
            write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
            self.writer.write_all(&[1u8]).unwrap(); // TCP interface
            write_ch_string(&mut self.writer, "os_user").unwrap();
            write_ch_string(&mut self.writer, "localhost").unwrap();
            write_ch_string(&mut self.writer, "join-exact-int-test").unwrap();
            write_varint(&mut self.writer, 24).unwrap();
            write_varint(&mut self.writer, 8).unwrap();
            write_varint(&mut self.writer, rev).unwrap();
            if rev >= 54060 {
                write_ch_string(&mut self.writer, "quota-1").unwrap();
            }
            if rev >= 54401 {
                write_varint(&mut self.writer, 0).unwrap(); // client_version_patch
            }
        }
        write_ch_string(&mut self.writer, "").unwrap(); // empty settings
        write_varint(&mut self.writer, 2).unwrap(); // COMPLETE stage
        write_varint(&mut self.writer, 0).unwrap(); // no compression
        write_ch_string(&mut self.writer, sql).unwrap();

        // Empty external-tables Client::Data block
        write_varint(&mut self.writer, 2).unwrap();
        if rev >= 50264 {
            write_ch_string(&mut self.writer, "").unwrap();
        }
        if rev >= 51903 {
            write_varint(&mut self.writer, 1).unwrap();
            self.writer.write_all(&[0u8]).unwrap();
            write_varint(&mut self.writer, 2).unwrap();
            self.writer.write_all(&(-1i32).to_le_bytes()).unwrap();
            write_varint(&mut self.writer, 0).unwrap();
        }
        write_varint(&mut self.writer, 0).unwrap();
        write_varint(&mut self.writer, 0).unwrap();
        self.writer.flush().unwrap();

        let mut cols: Vec<(String, String)> = Vec::new();
        let mut all_rows: Vec<Vec<String>> = Vec::new();
        loop {
            let pkt = read_varint(&mut self.reader).expect("read server pkt");
            match pkt {
                1 => {
                    let blk = read_native_block(&mut self.reader, rev);
                    if !blk.columns.is_empty() && cols.is_empty() {
                        cols = blk.columns;
                    }
                    all_rows.extend(blk.rows);
                }
                2 => {
                    let mut cbuf = [0u8; 4];
                    self.reader.read_exact(&mut cbuf).unwrap();
                    let code = i32::from_le_bytes(cbuf);
                    let name = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    let msg = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    panic!("Native TCP exception {code} ({name}): {msg}");
                }
                3 => {
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    if rev >= 51554 {
                        let _ = read_varint(&mut self.reader).unwrap();
                    }
                }
                5 => break, // EndOfStream
                6 => {
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    let mut b = [0u8; 1];
                    self.reader.read_exact(&mut b).unwrap();
                    let _ = read_varint(&mut self.reader).unwrap();
                    self.reader.read_exact(&mut b).unwrap();
                }
                14 => {
                    let _ = read_native_block(&mut self.reader, rev);
                }
                other => panic!("unexpected Native TCP server packet {other}"),
            }
        }
        (cols, all_rows)
    }
}

fn read_native_block<R: Read>(r: &mut R, rev: u64) -> NativeTcpBlock {
    if rev >= 50264 {
        let _tbl = read_ch_string(r, 4096).unwrap();
    }
    if rev >= 51903 {
        loop {
            let f = read_varint(r).unwrap();
            match f {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    r.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    r.read_exact(&mut b).unwrap();
                }
                _ => panic!("unknown block info field {f}"),
            }
        }
    }
    let n_cols = read_varint(r).unwrap() as usize;
    let n_rows = read_varint(r).unwrap() as usize;
    let mut columns = Vec::with_capacity(n_cols);
    let mut col_vals: Vec<Vec<String>> = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let name = read_ch_string(r, 4096).unwrap();
        let ty = read_ch_string(r, 4096).unwrap();
        let vals = if n_rows > 0 {
            decode_native_col(r, &ty, n_rows)
        } else {
            Vec::new()
        };
        columns.push((name, ty));
        col_vals.push(vals);
    }
    let mut rows = Vec::with_capacity(n_rows);
    for ri in 0..n_rows {
        let mut row = Vec::with_capacity(n_cols);
        for c in &col_vals {
            row.push(c[ri].clone());
        }
        rows.push(row);
    }
    NativeTcpBlock { columns, rows }
}

fn decode_native_col<R: Read>(r: &mut R, ty: &str, n_rows: usize) -> Vec<String> {
    if let Some(inner) = ty.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')) {
        let mut nulls = vec![0u8; n_rows];
        r.read_exact(&mut nulls).unwrap();
        let mut vals = decode_native_col(r, inner, n_rows);
        for (v, &n) in vals.iter_mut().zip(nulls.iter()) {
            if n != 0 {
                *v = "NULL".into();
            }
        }
        return vals;
    }
    match ty {
        "UInt64" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                u64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Int64" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                i64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Int128" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 16];
                r.read_exact(&mut b).unwrap();
                i128::from_le_bytes(b).to_string()
            })
            .collect(),
        "UInt128" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 16];
                r.read_exact(&mut b).unwrap();
                u128::from_le_bytes(b).to_string()
            })
            .collect(),
        "Float64" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                f64::from_le_bytes(b).to_string()
            })
            .collect(),
        "String" => (0..n_rows)
            .map(|_| read_ch_string(r, 1024 * 1024).unwrap())
            .collect(),
        other => panic!("unsupported native test column type: {other}"),
    }
}

fn assert_avg_close(actual: f64, expected: f64, label: &str) {
    let tol = expected.abs().max(1.0) * 1e-12;
    assert!(
        (actual - expected).abs() <= tol,
        "{label}: actual={actual} expected={expected} diff={} tol={tol}",
        (actual - expected).abs()
    );
}

/// Multi-hundred-thousand-row INNER JOIN over `UInt64` where `f64` summation drifts by > 100,000,
/// verified in BOTH memtable and flushed segments across HTTP `TSVWithNamesAndTypes`, HTTP `JSON`,
/// HTTP `Native`, and ClickHouse Native TCP.
#[test]
fn test_join_exact_uint64_large_scale_sum_and_aggs_memtable_and_flushed() {
    let dir = make_temp_dir("large_u64");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");
    db.custom_tables().set_memtable_max_rows(1_000_000);

    db.query("CREATE TABLE l (i UInt64, k UInt64, g UInt64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE r (k UInt64, h UInt64) ENGINE = MergeTree ORDER BY k")
        .unwrap();

    // 100,000 keys in `r`, 200,000 matching rows in `l` (2 rows per key).
    // Each `h` is ~5.497e12, so single-table sum(h) ~ 5.5e17 and joined sum(r.h) ~ 1.1e18 (> 2^53).
    const N_KEYS: usize = 100_000;
    let mut r_rows = Vec::with_capacity(N_KEYS);
    let mut l_rows = Vec::with_capacity(N_KEYS * 2);

    let mut exact_r_sum: i128 = 0;
    let mut exact_join_sum: i128 = 0;
    let mut naive_f64_join_sum: f64 = 0.0;
    let mut exact_min: i64 = i64::MAX;
    let mut exact_max: i64 = i64::MIN;
    let mut g_counts = [0u64; 4];
    let mut g_sums = [0i128; 4];
    let mut g_even_sums = [0i128; 4];
    let mut g_mins = [i64::MAX; 4];
    let mut g_maxs = [i64::MIN; 4];

    for k in 0..N_KEYS {
        let ku = k as i64;
        // Include odd/prime low digits so f64 accumulation drops low bits immediately above 2^53.
        let h: i64 = 5_497_209_763_123i64 + ku * 3_791 + (ku % 97) * 13 + (ku & 7);
        let g = k % 4;
        exact_r_sum += i128::from(h);
        exact_min = exact_min.min(h);
        exact_max = exact_max.max(h);

        let mut rr = BTreeMap::new();
        rr.insert("k".into(), JsonValue::Int(ku));
        rr.insert("h".into(), JsonValue::Int(h));
        r_rows.push(rr);

        for dup in 0..2 {
            let i_val = (k * 2 + dup) as i64;
            exact_join_sum += i128::from(h);
            naive_f64_join_sum += h as f64;
            g_counts[g] += 1;
            g_sums[g] += i128::from(h);
            if i_val % 2 == 0 {
                g_even_sums[g] += i128::from(h);
            }
            g_mins[g] = g_mins[g].min(h);
            g_maxs[g] = g_maxs[g].max(h);

            let mut lr = BTreeMap::new();
            lr.insert("i".into(), JsonValue::Int(i_val));
            lr.insert("k".into(), JsonValue::Int(ku));
            lr.insert("g".into(), JsonValue::Int(g as i64));
            l_rows.push(lr);
        }
    }

    assert_eq!(exact_join_sum, exact_r_sum * 2);
    assert_ne!(
        exact_join_sum, naive_f64_join_sum as i128,
        "dataset must genuinely lose precision when accumulated in f64"
    );

    db.custom_tables().insert_rows_bulk_no_wal("r", r_rows).unwrap();
    db.custom_tables().insert_rows_bulk_no_wal("l", l_rows).unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0"))
        .expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn tcp");
    let http_addr = http.addr.clone();
    let tcp_addr = tcp.addr;

    let ungrouped_sql = "SELECT \
        count() AS cnt, \
        sum(r.h) AS total_h, \
        sumIf(r.h, l.g = 0) AS g0_h, \
        sumIf(r.h, l.g = 999) AS empty_h, \
        avg(r.h) AS avg_h, \
        avgIf(r.h, l.g = 0) AS g0_avg_h, \
        min(r.h) AS min_h, \
        max(r.h) AS max_h, \
        minIf(r.h, l.g = 0) AS g0_min_h, \
        maxIf(r.h, l.g = 0) AS g0_max_h \
        FROM l INNER JOIN r ON l.k = r.k";

    let grouped_sql = "SELECT \
        l.g AS g, \
        count() AS cnt, \
        sum(r.h) AS s, \
        sumIf(r.h, l.i % 2 = 0) AS even_s, \
        avg(r.h) AS a, \
        min(r.h) AS mn, \
        max(r.h) AS mx \
        FROM l INNER JOIN r ON l.k = r.k \
        GROUP BY l.g ORDER BY l.g ASC";

    let expected_ungrp_types = vec![
        "UInt64", "UInt64", "UInt64", "UInt64", "Float64", "Float64", "UInt64", "UInt64",
        "UInt64", "UInt64",
    ];
    let expected_avg = (exact_join_sum as f64) / ((N_KEYS * 2) as f64);
    let expected_g0_avg = (g_sums[0] as f64) / (g_counts[0] as f64);

    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }

        // Single-table baseline matches half of joined sum exactly.
        let (_, st_types, st_rows) = query_tsv_with_types(&http_addr, "SELECT sum(h) AS s FROM r");
        assert_eq!(st_types, vec!["UInt64"], "single-table sum type ({stage})");
        assert_eq!(st_rows[0][0], exact_r_sum.to_string(), "single-table sum ({stage})");

        // 1. Ungrouped JOIN via TSVWithNamesAndTypes
        let (_, tsv_types, tsv_rows) = query_tsv_with_types(&http_addr, ungrouped_sql);
        assert_eq!(tsv_types, expected_ungrp_types, "ungrouped TSV types ({stage})");
        assert_eq!(tsv_rows.len(), 1, "ungrouped TSV row count ({stage})");
        assert_eq!(tsv_rows[0][0], (N_KEYS * 2).to_string(), "count ({stage})");
        assert_eq!(tsv_rows[0][1], exact_join_sum.to_string(), "sum(r.h) ({stage})");
        assert_eq!(tsv_rows[0][2], g_sums[0].to_string(), "sumIf g=0 ({stage})");
        assert_eq!(tsv_rows[0][3], "0", "sumIf 0 matches ({stage})");
        assert_avg_close(tsv_rows[0][4].parse().unwrap(), expected_avg, &format!("tsv avg ({stage})"));
        assert_avg_close(tsv_rows[0][5].parse().unwrap(), expected_g0_avg, &format!("tsv avgIf ({stage})"));
        assert_eq!(tsv_rows[0][6], exact_min.to_string(), "min ({stage})");
        assert_eq!(tsv_rows[0][7], exact_max.to_string(), "max ({stage})");
        assert_eq!(tsv_rows[0][8], g_mins[0].to_string(), "minIf ({stage})");
        assert_eq!(tsv_rows[0][9], g_maxs[0].to_string(), "maxIf ({stage})");

        // 2. Ungrouped JOIN via HTTP JSON
        let (meta, data) = query_http_json(&http_addr, ungrouped_sql);
        let meta_types: Vec<&str> = meta.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(meta_types, expected_ungrp_types, "ungrouped JSON meta types ({stage})");
        assert_eq!(data.len(), 1);
        assert_eq!(json_cell_exact_str(&data[0]["cnt"]), (N_KEYS * 2).to_string());
        assert_eq!(json_cell_exact_str(&data[0]["total_h"]), exact_join_sum.to_string());
        assert_eq!(json_cell_exact_str(&data[0]["g0_h"]), g_sums[0].to_string());
        assert_eq!(json_cell_exact_str(&data[0]["empty_h"]), "0");
        assert_avg_close(data[0]["avg_h"].as_f64().unwrap(), expected_avg, &format!("json avg ({stage})"));
        assert_avg_close(data[0]["g0_avg_h"].as_f64().unwrap(), expected_g0_avg, &format!("json avgIf ({stage})"));
        assert_eq!(json_cell_exact_str(&data[0]["min_h"]), exact_min.to_string());
        assert_eq!(json_cell_exact_str(&data[0]["max_h"]), exact_max.to_string());
        assert_eq!(json_cell_exact_str(&data[0]["g0_min_h"]), g_mins[0].to_string());
        assert_eq!(json_cell_exact_str(&data[0]["g0_max_h"]), g_maxs[0].to_string());

        // 3. Ungrouped JOIN via HTTP FORMAT Native
        let (nst, nbody) = http_query(&http_addr, &format!("{ungrouped_sql} FORMAT Native"));
        assert_eq!(nst, 200, "FORMAT Native failed ({stage})");
        let (_, nrows) = decode_http_native_blocks(&nbody).expect("decode http native");
        assert_eq!(nrows.len(), 1);
        assert_eq!(nrows[0]["total_h"], JsonValue::Int(exact_join_sum as i64));
        assert_eq!(nrows[0]["g0_h"], JsonValue::Int(g_sums[0] as i64));
        assert_eq!(nrows[0]["min_h"], JsonValue::Int(exact_min));
        assert_eq!(nrows[0]["max_h"], JsonValue::Int(exact_max));

        // 4. Ungrouped JOIN via Native TCP
        let mut tcp_client = MinimalNativeTcpClient::connect(tcp_addr);
        let (tcp_cols, tcp_rows) = tcp_client.select(ungrouped_sql);
        let tcp_types: Vec<&str> = tcp_cols.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(tcp_types, expected_ungrp_types, "ungrouped Native TCP types ({stage})");
        assert_eq!(tcp_rows.len(), 1);
        assert_eq!(tcp_rows[0][0], (N_KEYS * 2).to_string());
        assert_eq!(tcp_rows[0][1], exact_join_sum.to_string(), "Native TCP sum(r.h) ({stage})");
        assert_eq!(tcp_rows[0][2], g_sums[0].to_string(), "Native TCP sumIf ({stage})");
        assert_eq!(tcp_rows[0][3], "0", "Native TCP empty sumIf ({stage})");
        assert_avg_close(tcp_rows[0][4].parse().unwrap(), expected_avg, &format!("tcp avg ({stage})"));
        assert_eq!(tcp_rows[0][6], exact_min.to_string());
        assert_eq!(tcp_rows[0][7], exact_max.to_string());
        assert_eq!(tcp_rows[0][8], g_mins[0].to_string());
        assert_eq!(tcp_rows[0][9], g_maxs[0].to_string());

        // 5. Grouped JOIN via TSVWithNamesAndTypes, HTTP JSON, and Native TCP
        let expected_grp_types = vec![
            "UInt64", "UInt64", "UInt64", "UInt64", "Float64", "UInt64", "UInt64",
        ];
        let (_, g_tsv_types, g_tsv_rows) = query_tsv_with_types(&http_addr, grouped_sql);
        assert_eq!(g_tsv_types, expected_grp_types, "grouped TSV types ({stage})");
        assert_eq!(g_tsv_rows.len(), 4);
        let (g_meta, g_data) = query_http_json(&http_addr, grouped_sql);
        assert_eq!(
            g_meta.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            expected_grp_types,
            "grouped JSON meta types ({stage})"
        );
        let (g_tcp_cols, g_tcp_rows) = tcp_client.select(grouped_sql);
        assert_eq!(
            g_tcp_cols.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            expected_grp_types,
            "grouped Native TCP types ({stage})"
        );
        for g in 0..4usize {
            assert_eq!(g_tsv_rows[g][0], g.to_string());
            assert_eq!(g_tsv_rows[g][1], g_counts[g].to_string());
            assert_eq!(g_tsv_rows[g][2], g_sums[g].to_string(), "grouped TSV sum g={g} ({stage})");
            assert_eq!(g_tsv_rows[g][3], g_even_sums[g].to_string(), "grouped TSV sumIf g={g} ({stage})");
            assert_avg_close(
                g_tsv_rows[g][4].parse().unwrap(),
                (g_sums[g] as f64) / (g_counts[g] as f64),
                &format!("grouped TSV avg g={g} ({stage})"),
            );
            assert_eq!(g_tsv_rows[g][5], g_mins[g].to_string());
            assert_eq!(g_tsv_rows[g][6], g_maxs[g].to_string());

            assert_eq!(json_cell_exact_str(&g_data[g]["s"]), g_sums[g].to_string());
            assert_eq!(json_cell_exact_str(&g_data[g]["even_s"]), g_even_sums[g].to_string());
            assert_eq!(json_cell_exact_str(&g_data[g]["mn"]), g_mins[g].to_string());
            assert_eq!(json_cell_exact_str(&g_data[g]["mx"]), g_maxs[g].to_string());

            assert_eq!(g_tcp_rows[g][2], g_sums[g].to_string(), "grouped TCP sum g={g} ({stage})");
            assert_eq!(g_tcp_rows[g][3], g_even_sums[g].to_string(), "grouped TCP sumIf g={g} ({stage})");
            assert_eq!(g_tcp_rows[g][5], g_mins[g].to_string());
            assert_eq!(g_tcp_rows[g][6], g_maxs[g].to_string());
        }
    }

    drop(tcp);
    drop(http);
    drop(db);
}

/// Exact `sum`, `sumIf`, `avg`, `avgIf`, `min`, `max`, `minIf`, `maxIf` across `UInt64`
/// (including sums and values > `i64::MAX`), `Int64` (beyond `±2^53`), and `Int128` (beyond
/// `±2^63`) over `INNER`, `LEFT`, `RIGHT`, `FULL`, `CROSS`, and multi-key JOINs in both
/// memtable and flushed segments, checking HTTP `TSVWithNamesAndTypes`, HTTP `JSON`, and Native TCP.
#[test]
fn test_join_exact_uint64_int64_int128_across_join_kinds_memtable_and_flushed() {
    let dir = make_temp_dir("multi_types_joins");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query(
        "CREATE TABLE jl (k1 UInt64, k2 UInt64, grp String, flag UInt64) ENGINE = MergeTree ORDER BY k1",
    )
    .unwrap();
    db.query(
        "CREATE TABLE jr (k1 UInt64, k2 UInt64, u_col UInt64, i_col Int64, big_col Int128) ENGINE = MergeTree ORDER BY k1",
    )
    .unwrap();

    // Also a dedicated UInt64 table with individual values both < i64::MAX and > i64::MAX.
    db.query("CREATE TABLE ul (k UInt64, tag String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE ur (k UInt64, v UInt64) ENGINE = MergeTree ORDER BY k")
        .unwrap();

    let l_data = [
        (1i64, 10i64, "a", 1i64),
        (2, 20, "a", 1),
        (3, 30, "b", 0),
        (4, 40, "b", 1), // unmatched in jr -> tests LEFT/FULL NULL handling
    ];
    let mut jl_rows = Vec::new();
    for (k1, k2, grp, flag) in l_data {
        let mut m = BTreeMap::new();
        m.insert("k1".into(), JsonValue::Int(k1));
        m.insert("k2".into(), JsonValue::Int(k2));
        m.insert("grp".into(), JsonValue::String(grp.into()));
        m.insert("flag".into(), JsonValue::Int(flag));
        jl_rows.push(m);
    }
    db.custom_tables().insert_rows("jl", jl_rows).unwrap();

    // Values chosen so:
    // - u_col values fit in i64 individually (above 2^53) AND their sum exceeds i64::MAX while fitting in UInt64!
    // - i_col has positive and negative Int64 values beyond ±2^53 that round in f64!
    // - big_col has Int128 values beyond ±2^63 (including "900..." vs "1000..." to catch lexicographic MIN/MAX bugs!).
    let u1: i64 = 5_000_000_000_000_000_001;
    let u2: i64 = 5_000_000_000_000_000_003;
    let u3: i64 = 4_000_000_000_000_000_007;
    let u5: i64 = 3_000_000_000_000_000_009; // unmatched in jl -> tests RIGHT/FULL

    let i1: i64 = (1i64 << 53) + 1; // 9_007_199_254_740_993
    let i2: i64 = -((1i64 << 53) + 5); // -9_007_199_254_740_997
    let i3: i64 = (1i64 << 55) + 11; // 36_028_797_018_963_979 (max)
    let i5: i64 = -((1i64 << 54) + 16); // -18_014_398_509_482_000 (min)

    let b1: i128 = 100_000_000_000_000_000_000_001;
    let b2: i128 = 90_000_000_000_000_000_000_007;
    let b3: i128 = -100_000_000_000_000_000_000_003;
    let b5: i128 = 200_000_000_000_000_000_000_009;

    let r_data = [
        (1i64, 10i64, u1, i1, b1),
        (2, 20, u2, i2, b2),
        (3, 30, u3, i3, b3),
        (5, 50, u5, i5, b5), // unmatched in jl
    ];
    let mut jr_rows = Vec::new();
    for (k1, k2, u, iv, bv) in r_data {
        let mut m = BTreeMap::new();
        m.insert("k1".into(), JsonValue::Int(k1));
        m.insert("k2".into(), JsonValue::Int(k2));
        m.insert("u_col".into(), JsonValue::Int(u));
        m.insert("i_col".into(), JsonValue::Int(iv));
        m.insert("big_col".into(), JsonValue::String(bv.to_string()));
        jr_rows.push(m);
    }
    db.custom_tables().insert_rows("jr", jr_rows).unwrap();

    // Populate ul / ur with UInt64 values both < i64::MAX and > i64::MAX
    let uv1: u64 = 5;
    let uv2: u64 = 10_000_000_000_000_000_001; // > i64::MAX
    let uv3: u64 = 8_000_000_000_000_000_003; // < i64::MAX, sum = 18_000_000_000_000_000_009 <= u64::MAX
    let mut ul_rows = Vec::new();
    for (k, tag) in [(1i64, "x"), (2, "x"), (3, "y"), (4, "y")] {
        let mut m = BTreeMap::new();
        m.insert("k".into(), JsonValue::Int(k));
        m.insert("tag".into(), JsonValue::String(tag.into()));
        ul_rows.push(m);
    }
    db.custom_tables().insert_rows("ul", ul_rows).unwrap();
    let mut ur_rows = Vec::new();
    for (k, v) in [(1i64, uv1), (2, uv2), (3, uv3)] {
        let mut m = BTreeMap::new();
        m.insert("k".into(), JsonValue::Int(k));
        if v <= i64::MAX as u64 {
            m.insert("v".into(), JsonValue::Int(v as i64));
        } else {
            m.insert("v".into(), JsonValue::String(v.to_string()));
        }
        ur_rows.push(m);
    }
    db.custom_tables().insert_rows("ur", ur_rows).unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0"))
        .expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn tcp");
    let http_addr = http.addr.clone();
    let tcp_addr = tcp.addr;

    let inner_u_sum: i128 = i128::from(u1) + i128::from(u2) + i128::from(u3); // 14_000_000_000_000_000_011 (> i64::MAX!)
    let inner_u_if: i128 = i128::from(u1) + i128::from(u2); // 10_000_000_000_000_000_004 (> i64::MAX!)
    let inner_i_sum: i128 = i128::from(i1) + i128::from(i2) + i128::from(i3);
    let inner_i_if: i128 = i128::from(i1) + i128::from(i2);
    let inner_b_sum: i128 = b1 + b2 + b3;
    let inner_b_if: i128 = b1 + b2;

    let full_u_sum: i128 = inner_u_sum + i128::from(u5); // 17_000_000_000_000_000_020 (<= u64::MAX)
    let full_i_sum: i128 = inner_i_sum + i128::from(i5);
    let full_b_sum: i128 = inner_b_sum + b5;

    let cross_i_sum: i128 = full_i_sum * 4; // 4 left rows * 4 right rows
    let cross_b_sum: i128 = full_b_sum * 4;

    let expected_types = vec![
        "UInt64", "UInt64", "Int64", "Int64", "Int128", "Int128",
        "UInt64", "UInt64", "Int64", "Int64", "Int128", "Int128",
        "Float64", "Float64",
    ];

    let select_body = "SELECT \
        sum(jr.u_col) AS su, \
        sumIf(jr.u_col, jl.flag = 1) AS su_if, \
        sum(jr.i_col) AS si, \
        sumIf(jr.i_col, jl.flag = 1) AS si_if, \
        sum(jr.big_col) AS sb, \
        sumIf(jr.big_col, jl.flag = 1) AS sb_if, \
        min(jr.u_col) AS minu, \
        max(jr.u_col) AS maxu, \
        min(jr.i_col) AS mini, \
        max(jr.i_col) AS maxi, \
        min(jr.big_col) AS minb, \
        max(jr.big_col) AS maxb, \
        avg(jr.i_col) AS avgi, \
        avgIf(jr.i_col, jl.flag = 1) AS avgi_if";

    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            for t in ["jl", "jr", "ul", "ur"] {
                db.custom_tables().flush_table(t).unwrap();
            }
        }

        let mut tcp_client = MinimalNativeTcpClient::connect(tcp_addr);

        // 1. Multi-key INNER JOIN & LEFT JOIN (same matched right rows; LEFT adds NULL right row)
        for join_kind in ["INNER JOIN", "LEFT JOIN"] {
            let sql = format!(
                "{select_body} FROM jl {join_kind} jr ON jl.k1 = jr.k1 AND jl.k2 = jr.k2"
            );
            let (_, tsv_types, tsv_rows) = query_tsv_with_types(&http_addr, &sql);
            assert_eq!(tsv_types, expected_types, "{join_kind} TSV types ({stage})");
            assert_eq!(tsv_rows.len(), 1);
            assert_eq!(tsv_rows[0][0], inner_u_sum.to_string(), "{join_kind} su ({stage})");
            assert_eq!(tsv_rows[0][1], inner_u_if.to_string(), "{join_kind} su_if ({stage})");
            assert_eq!(tsv_rows[0][2], inner_i_sum.to_string(), "{join_kind} si ({stage})");
            assert_eq!(tsv_rows[0][3], inner_i_if.to_string(), "{join_kind} si_if ({stage})");
            assert_eq!(tsv_rows[0][4], inner_b_sum.to_string(), "{join_kind} sb ({stage})");
            assert_eq!(tsv_rows[0][5], inner_b_if.to_string(), "{join_kind} sb_if ({stage})");
            assert_eq!(tsv_rows[0][6], u3.to_string(), "{join_kind} minu ({stage})");
            assert_eq!(tsv_rows[0][7], u2.to_string(), "{join_kind} maxu ({stage})");
            assert_eq!(tsv_rows[0][8], i2.to_string(), "{join_kind} mini ({stage})");
            assert_eq!(tsv_rows[0][9], i3.to_string(), "{join_kind} maxi ({stage})");
            assert_eq!(tsv_rows[0][10], b3.to_string(), "{join_kind} minb ({stage})");
            assert_eq!(tsv_rows[0][11], b1.to_string(), "{join_kind} maxb ({stage})");
            assert_avg_close(
                tsv_rows[0][12].parse().unwrap(),
                (inner_i_sum as f64) / 3.0,
                &format!("{join_kind} avgi ({stage})"),
            );
            assert_avg_close(
                tsv_rows[0][13].parse().unwrap(),
                (inner_i_if as f64) / 2.0,
                &format!("{join_kind} avgi_if ({stage})"),
            );

            // HTTP JSON check
            let (meta, data) = query_http_json(&http_addr, &sql);
            assert_eq!(
                meta.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
                expected_types,
                "{join_kind} JSON meta types ({stage})"
            );
            assert_eq!(json_cell_exact_str(&data[0]["su"]), inner_u_sum.to_string());
            assert_eq!(json_cell_exact_str(&data[0]["si"]), inner_i_sum.to_string());
            assert_eq!(json_cell_exact_str(&data[0]["sb"]), inner_b_sum.to_string());
            assert_eq!(json_cell_exact_str(&data[0]["minb"]), b3.to_string());
            assert_eq!(json_cell_exact_str(&data[0]["maxb"]), b1.to_string());

            // Native TCP check
            let (tcp_cols, tcp_rows) = tcp_client.select(&sql);
            assert_eq!(
                tcp_cols.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
                expected_types,
                "{join_kind} Native TCP types ({stage})"
            );
            assert_eq!(tcp_rows[0][0], inner_u_sum.to_string(), "{join_kind} TCP su ({stage})");
            assert_eq!(tcp_rows[0][2], inner_i_sum.to_string(), "{join_kind} TCP si ({stage})");
            assert_eq!(tcp_rows[0][4], inner_b_sum.to_string(), "{join_kind} TCP sb ({stage})");
            assert_eq!(tcp_rows[0][10], b3.to_string(), "{join_kind} TCP minb ({stage})");
            assert_eq!(tcp_rows[0][11], b1.to_string(), "{join_kind} TCP maxb ({stage})");
        }

        // 2. RIGHT JOIN & FULL JOIN (includes unmatched right row k1=5)
        for join_kind in ["RIGHT JOIN", "FULL JOIN"] {
            let sql = format!(
                "{select_body} FROM jl {join_kind} jr ON jl.k1 = jr.k1 AND jl.k2 = jr.k2"
            );
            let (_, tsv_types, tsv_rows) = query_tsv_with_types(&http_addr, &sql);
            assert_eq!(tsv_types, expected_types, "{join_kind} TSV types ({stage})");
            assert_eq!(tsv_rows[0][0], full_u_sum.to_string(), "{join_kind} su ({stage})");
            assert_eq!(tsv_rows[0][1], inner_u_if.to_string(), "{join_kind} su_if ({stage})");
            assert_eq!(tsv_rows[0][2], full_i_sum.to_string(), "{join_kind} si ({stage})");
            assert_eq!(tsv_rows[0][4], full_b_sum.to_string(), "{join_kind} sb ({stage})");
            assert_eq!(tsv_rows[0][6], u5.to_string(), "{join_kind} minu ({stage})");
            assert_eq!(tsv_rows[0][7], u2.to_string(), "{join_kind} maxu ({stage})");
            assert_eq!(tsv_rows[0][8], i5.to_string(), "{join_kind} mini ({stage})");
            assert_eq!(tsv_rows[0][9], i3.to_string(), "{join_kind} maxi ({stage})");
            assert_eq!(tsv_rows[0][10], b3.to_string(), "{join_kind} minb ({stage})");
            assert_eq!(tsv_rows[0][11], b5.to_string(), "{join_kind} maxb ({stage})");
        }

        // 3. CROSS JOIN (4 * 4 = 16 rows)
        let cross_sql = "SELECT count() AS c, sum(jr.i_col) AS si, sum(jr.big_col) AS sb, \
                         min(jr.big_col) AS minb, max(jr.big_col) AS maxb \
                         FROM jl CROSS JOIN jr";
        let (_, c_types, c_rows) = query_tsv_with_types(&http_addr, cross_sql);
        assert_eq!(c_types, vec!["UInt64", "Int64", "Int128", "Int128", "Int128"]);
        assert_eq!(c_rows[0][0], "16");
        assert_eq!(c_rows[0][1], cross_i_sum.to_string(), "CROSS JOIN si ({stage})");
        assert_eq!(c_rows[0][2], cross_b_sum.to_string(), "CROSS JOIN sb ({stage})");
        assert_eq!(c_rows[0][3], b3.to_string(), "CROSS JOIN minb ({stage})");
        assert_eq!(c_rows[0][4], b5.to_string(), "CROSS JOIN maxb ({stage})");

        // 4. Grouped multi-key LEFT JOIN with minIf / maxIf over Int128 & UInt64
        let grp_sql = "SELECT jl.grp, sum(jr.u_col) AS su, sum(jr.big_col) AS sb, \
                       minIf(jr.big_col, jl.flag = 1) AS minb_f, \
                       maxIf(jr.big_col, jl.flag = 1) AS maxb_f \
                       FROM jl LEFT JOIN jr ON jl.k1 = jr.k1 AND jl.k2 = jr.k2 \
                       GROUP BY jl.grp ORDER BY jl.grp ASC";
        let (_, g_types, g_rows) = query_tsv_with_types(&http_addr, grp_sql);
        assert_eq!(g_types, vec!["String", "UInt64", "Int128", "Int128", "Int128"]);
        assert_eq!(g_rows.len(), 2);
        // grp = 'a': matched (k1=1,2), flag=1 on both -> min=b2 (90e21+7), max=b1 (100e21+1)
        assert_eq!(g_rows[0][0], "a");
        assert_eq!(g_rows[0][1], (i128::from(u1) + i128::from(u2)).to_string());
        assert_eq!(g_rows[0][2], (b1 + b2).to_string());
        assert_eq!(g_rows[0][3], b2.to_string(), "numeric Int128 minIf must rank 90e21 < 100e21 ({stage})");
        assert_eq!(g_rows[0][4], b1.to_string(), "numeric Int128 maxIf must rank 100e21 > 90e21 ({stage})");
        // grp = 'b': matched (k1=3, flag=0) + unmatched (k1=4, flag=1, right=NULL)
        assert_eq!(g_rows[1][0], "b");
        assert_eq!(g_rows[1][1], u3.to_string());
        assert_eq!(g_rows[1][2], b3.to_string());
        assert_eq!(g_rows[1][3], "\\N");
        assert_eq!(g_rows[1][4], "\\N");

        // 5. UInt64 table with individual values > i64::MAX (`10_000_000_000_000_000_001`) + `5`:
        //    verifies INNER JOIN and LEFT JOIN preserve exact UInt64 sum/min/max above i64::MAX!
        let expected_uv_sum: u128 = u128::from(uv1) + u128::from(uv2) + u128::from(uv3);
        for jk in ["INNER JOIN", "LEFT JOIN"] {
            let usql = format!(
                "SELECT sum(ur.v) AS sv, min(ur.v) AS mnv, max(ur.v) AS mxv \
                 FROM ul {jk} ur ON ul.k = ur.k"
            );
            let (_, utypes, urows) = query_tsv_with_types(&http_addr, &usql);
            assert_eq!(utypes, vec!["UInt64", "UInt64", "UInt64"], "wide u64 {jk} types ({stage})");
            assert_eq!(urows[0][0], expected_uv_sum.to_string(), "wide u64 {jk} sum ({stage})");
            assert_eq!(urows[0][1], uv1.to_string(), "wide u64 {jk} min must be 5 not 10^19 ({stage})");
            assert_eq!(urows[0][2], uv2.to_string(), "wide u64 {jk} max must be 10^19+1 ({stage})");

            let (utcp_cols, utcp_rows) = tcp_client.select(&usql);
            assert_eq!(
                utcp_cols.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
                vec!["UInt64", "UInt64", "UInt64"],
                "wide u64 {jk} TCP types ({stage})"
            );
            assert_eq!(utcp_rows[0][0], expected_uv_sum.to_string(), "wide u64 {jk} TCP sum ({stage})");
            assert_eq!(utcp_rows[0][1], uv1.to_string(), "wide u64 {jk} TCP min ({stage})");
            assert_eq!(utcp_rows[0][2], uv2.to_string(), "wide u64 {jk} TCP max ({stage})");
        }
    }

    drop(tcp);
    drop(http);
    drop(db);
}

#[test]
fn spilled_group_by_and_wide_sum_order_by_are_exact() {
    let dir = make_temp_dir("join_spill_order");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.query_spill_threshold_bytes = Some(64);
    let db = TrajectDb::open(cfg).unwrap();
    db.custom_tables().set_memtable_max_rows(1_000_000);

    const SPILL_PAD_GROUPS: usize = 100;
    db.query("CREATE TABLE sp_l (g String) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    let mut sp_l_vals = vec!["('small')".to_string(), "('huge')".to_string(), "('rnd')".to_string()];
    for i in 0..SPILL_PAD_GROUPS {
        sp_l_vals.push(format!("('pad_0000000000000000_{i:03}')"));
    }
    db.query(&format!("INSERT INTO sp_l VALUES {}", sp_l_vals.join(", ")))
        .unwrap();
    db.query("CREATE TABLE sp_u (g String, v UInt64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    let big_half = 5_000_000_000_000_000_003u64;
    let big = u128::from(big_half) * 2;
    let two53 = 1u64 << 53;
    let mut sp_u_vals = vec![
        "('small', 5)".to_string(),
        format!("('huge', {big_half})"),
        format!("('rnd', {})", two53 + 1),
    ];
    for i in 0..SPILL_PAD_GROUPS {
        sp_u_vals.push(format!("('pad_0000000000000000_{i:03}', {})", i + 1));
    }
    sp_u_vals.push(format!("('huge', {big_half})"));
    sp_u_vals.push(format!("('rnd', {})", two53 + 2));
    db.query(&format!("INSERT INTO sp_u VALUES {}", sp_u_vals.join(", ")))
        .unwrap();

    // 1. Spilled GROUP BY over JOIN preserves exact UInt64 SUM, correctly rounded AVG,
    // and actually flushes to disk across multiple runs. Use LEFT JOIN so the query takes
    // the general row aggregation path (`try_execute_spilled_aggregation`) rather than the
    // in-memory vectorized INNER JOIN fast path.
    let spill_dir = dir.0.join("spill_work");
    std::fs::create_dir_all(&spill_dir).unwrap();
    let qctx = QueryExecutionContext::new(None, 16 * 1024 * 1024, None)
        .with_spill(spill_dir.clone(), 1);
    let sp_res = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT sp_l.g, sum(sp_u.v) AS s, avg(sp_u.v) AS a \
             FROM sp_l LEFT JOIN sp_u ON sp_l.g = sp_u.g \
             GROUP BY sp_l.g ORDER BY sp_l.g ASC",
        )
        .unwrap(),
        None,
        "",
        &qctx,
    )
    .unwrap();
    assert!(
        qctx.exec_stats.agg_spill_flushes() >= 2,
        "expected spilled GROUP BY to flush multiple runs to disk, got {}",
        qctx.exec_stats.agg_spill_flushes()
    );
    let mut by_g = std::collections::BTreeMap::new();
    for r in sp_res.rows {
        let g = r[0].as_str().unwrap().to_string();
        by_g.insert(g, (r[1].clone(), r[2].clone()));
    }
    assert_eq!(by_g["huge"].0, JsonValue::String(big.to_string()));
    assert_eq!(by_g["small"].0, JsonValue::Int(5));
    let expected_sum = u128::from(two53 + 1) + u128::from(two53 + 2);
    assert_eq!(by_g["rnd"].0, JsonValue::Int(expected_sum as i64));
    let got_avg = by_g["rnd"].1.as_f64().unwrap();
    assert_eq!(
        got_avg.to_bits(),
        ((two53 + 2) as f64).to_bits(),
        "spilled AVG(2^53+1, 2^53+2) must round to 2^53+2"
    );

    // 2. Spilled GROUP BY MIN/MAX over UInt64 (> i64::MAX) and Int128 values must compare numerically.
    // Use pairs whose lexicographic order disagrees with numeric order so the test fails if the
    // spilled path ever falls back to `compare_json_total`.
    db.query("CREATE TABLE sp_mm (g String, u UInt64, s Int128) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    let u_mid = 9_500_000_000_000_000_000u64; // 19 digits (> i64::MAX)
    let u_big = 10_000_000_000_000_000_006u64; // 20 digits ("10..." < "95..." lex)
    let s_pos_small: i128 = 90_000_000_000_000_000_000_007; // 23 digits
    let s_pos_big: i128 = 100_000_000_000_000_000_000_003; // 24 digits ("10..." < "90..." lex)
    let s_neg_small: i128 = -9_000_000_000_000_000_000_000; // -9e21 ("-2..." < "-9..." lex)
    let s_neg_big: i128 = -2_000_000_000_000_000_000_000; // -2e21
    let mut mm_rows = Vec::with_capacity(SPILL_PAD_GROUPS + 4);
    let make_mm_row = |g: String, u: JsonValue, s: JsonValue| {
        let mut m = BTreeMap::new();
        m.insert("g".into(), JsonValue::String(g));
        m.insert("u".into(), u);
        m.insert("s".into(), s);
        m
    };
    mm_rows.push(make_mm_row(
        "a".into(),
        JsonValue::String(u_big.to_string()),
        JsonValue::String(s_pos_big.to_string()),
    ));
    mm_rows.push(make_mm_row(
        "b".into(),
        JsonValue::String(u_big.to_string()),
        JsonValue::String(s_neg_big.to_string()),
    ));
    for i in 0..SPILL_PAD_GROUPS {
        mm_rows.push(make_mm_row(
            format!("pad_0000000000000000_{i:03}"),
            JsonValue::Int(i as i64 + 1),
            JsonValue::Int(i as i64 + 1),
        ));
    }
    mm_rows.push(make_mm_row(
        "a".into(),
        JsonValue::String(u_mid.to_string()),
        JsonValue::String(s_pos_small.to_string()),
    ));
    mm_rows.push(make_mm_row(
        "b".into(),
        JsonValue::Int(5),
        JsonValue::String(s_neg_small.to_string()),
    ));
    db.custom_tables().insert_rows("sp_mm", mm_rows).unwrap();
    let qctx_mm = QueryExecutionContext::new(None, 16 * 1024 * 1024, None)
        .with_spill(spill_dir.clone(), 1);
    let mm_res = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT sp_mm.g, min(sp_mm.u), max(sp_mm.u), min(sp_mm.s), max(sp_mm.s) FROM sp_mm LEFT JOIN sp_l ON sp_mm.g = sp_l.g GROUP BY sp_mm.g ORDER BY sp_mm.g ASC",
        )
        .unwrap(),
        None,
        "",
        &qctx_mm,
    )
    .unwrap();
    assert!(
        qctx_mm.exec_stats.agg_spill_flushes() >= 2,
        "expected spilled MIN/MAX GROUP BY to flush multiple runs, got {}",
        qctx_mm.exec_stats.agg_spill_flushes()
    );
    let row_a = mm_res
        .rows
        .iter()
        .find(|r| r[0] == JsonValue::String("a".into()))
        .unwrap();
    assert_eq!(row_a[1], JsonValue::String(u_mid.to_string()));
    assert_eq!(row_a[2], JsonValue::String(u_big.to_string()));
    assert_eq!(row_a[3], JsonValue::String(s_pos_small.to_string()));
    assert_eq!(row_a[4], JsonValue::String(s_pos_big.to_string()));
    let row_b = mm_res
        .rows
        .iter()
        .find(|r| r[0] == JsonValue::String("b".into()))
        .unwrap();
    assert_eq!(row_b[1], JsonValue::Int(5));
    assert_eq!(row_b[2], JsonValue::String(u_big.to_string()));
    assert_eq!(row_b[3], JsonValue::String(s_neg_small.to_string()));
    assert_eq!(row_b[4], JsonValue::String(s_neg_big.to_string()));

    // 3. Flushed JOIN ORDER BY sum(v) DESC LIMIT 1 must rank 10000000000000000006 > 5 numerically.
    db.flush().unwrap();
    let ord_res = db
        .query("SELECT sp_l.g, sum(sp_u.v) AS s FROM sp_l INNER JOIN sp_u ON sp_l.g = sp_u.g WHERE sp_l.g IN ('small', 'huge') GROUP BY sp_l.g ORDER BY s DESC LIMIT 1")
        .unwrap();
    assert_eq!(ord_res.rows.len(), 1);
    assert_eq!(ord_res.rows[0][0], JsonValue::String("huge".into()));
    assert_eq!(ord_res.rows[0][1], JsonValue::String(big.to_string()));

    drop(db);
}

#[test]
fn wide_sum_order_by_window_setop_outer_and_cast_alias() {
    let dir = make_temp_dir("join_wide_order_paths");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE wl (g String) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO wl VALUES ('mid'), ('huge')")
        .unwrap();
    db.query("CREATE TABLE wr (g String, h UInt64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    let mid_lo = 4_749_999_999_999_999_999u64;
    let mid_hi = 4_750_000_000_000_000_001u64;
    let mid = u128::from(mid_lo) + u128::from(mid_hi); // 9_500_000_000_000_000_000 (19 digits > i64::MAX)
    let big_lo = 5_000_000_000_000_000_002u64;
    let big_hi = 5_000_000_000_000_000_004u64;
    let big = u128::from(big_lo) + u128::from(big_hi); // 10_000_000_000_000_000_006 (20 digits; lex < mid)
    db.query(&format!(
        "INSERT INTO wr VALUES \
         ('mid', {mid_lo}), ('mid', {mid_hi}), ('mid', {mid_hi}), \
         ('huge', {big_lo}), ('huge', {big_hi}), ('huge', {big_hi})"
    ))
    .unwrap();
    db.query("CREATE TABLE cast_t (v UInt64) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    db.query("INSERT INTO cast_t VALUES (5), (10)").unwrap();

    // 1. Window ORDER BY (direct agg expression and alias, for both plain sum and sum(DISTINCT)).
    // Uses 19-digit 9500000000000000000 vs 20-digit 10000000000000000006 (and plain sum 14250...
    // vs 15000... / separate non-duplicate table) so `compare_json_total` would misorder them.
    db.query("CREATE TABLE wr_plain (g String, h UInt64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query(&format!(
        "INSERT INTO wr_plain VALUES \
         ('mid', {mid_lo}), ('mid', {mid_hi}), \
         ('huge', {big_lo}), ('huge', {big_hi})"
    ))
    .unwrap();
    for win_sql in [
        "SELECT wl.g, sum(DISTINCT wr.h) AS s, rank() OVER (ORDER BY sum(DISTINCT wr.h) DESC) AS rk \
         FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g ORDER BY rk ASC",
        "SELECT wl.g, sum(DISTINCT wr.h) AS s, rank() OVER (ORDER BY s DESC) AS rk \
         FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g ORDER BY rk ASC",
        "SELECT wl.g, sum(wr_plain.h) AS s, rank() OVER (ORDER BY sum(wr_plain.h) DESC) AS rk \
         FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g GROUP BY wl.g ORDER BY rk ASC",
        "SELECT wl.g, sum(wr_plain.h) AS s, rank() OVER (ORDER BY s DESC) AS rk \
         FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g GROUP BY wl.g ORDER BY rk ASC",
    ] {
        let win_res = db.query(win_sql).unwrap();
        assert_eq!(win_res.rows.len(), 2, "{win_sql}");
        assert_eq!(win_res.rows[0][0], JsonValue::String("huge".into()), "{win_sql}");
        assert_eq!(win_res.rows[0][1], JsonValue::String(big.to_string()), "{win_sql}");
        assert_eq!(win_res.rows[0][2], JsonValue::Int(1), "{win_sql}");
        assert_eq!(win_res.rows[1][0], JsonValue::String("mid".into()), "{win_sql}");
        assert_eq!(win_res.rows[1][1], JsonValue::String(mid.to_string()), "{win_sql}");
        assert_eq!(win_res.rows[1][2], JsonValue::Int(2), "{win_sql}");
    }

    // 1b. sum(DISTINCT ...) over UInt64 ordered by alias and directly.
    for distinct_sql in [
        "SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g ORDER BY s DESC LIMIT 1",
        "SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g ORDER BY sum(DISTINCT wr.h) DESC LIMIT 1",
    ] {
        let dist_res = db.query(distinct_sql).unwrap();
        assert_eq!(dist_res.rows.len(), 1, "{distinct_sql}");
        assert_eq!(dist_res.rows[0][0], JsonValue::String("huge".into()), "{distinct_sql}");
        assert_eq!(dist_res.rows[0][1], JsonValue::String(big.to_string()), "{distinct_sql}");
    }

    // 2. Set-operation ORDER BY (both wide sums for plain sum and sum(DISTINCT), Float64 vs wide sum, literal int vs wide sum, and CAST AS String).
    for setop_sql in [
        "SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g WHERE wl.g = 'mid' GROUP BY wl.g \
         UNION ALL \
         SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g WHERE wl.g = 'huge' GROUP BY wl.g \
         ORDER BY s DESC LIMIT 1",
        "SELECT wl.g, sum(wr_plain.h) AS s FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g WHERE wl.g = 'mid' GROUP BY wl.g \
         UNION ALL \
         SELECT wl.g, sum(wr_plain.h) AS s FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g WHERE wl.g = 'huge' GROUP BY wl.g \
         ORDER BY s DESC LIMIT 1",
    ] {
        let setop_res = db.query(setop_sql).unwrap();
        assert_eq!(setop_res.rows.len(), 1, "{setop_sql}");
        assert_eq!(setop_res.rows[0][0], JsonValue::String("huge".into()), "{setop_sql}");
        assert_eq!(setop_res.rows[0][1], JsonValue::String(big.to_string()), "{setop_sql}");
    }

    for setop_flt_sql in [
        "SELECT 'flt' AS g, 1.5e19 AS s \
         UNION ALL \
         SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g WHERE wl.g = 'mid' GROUP BY wl.g \
         ORDER BY s DESC LIMIT 1",
        "SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g WHERE wl.g = 'mid' GROUP BY wl.g \
         UNION ALL \
         SELECT 'flt' AS g, 1.5e19 AS s \
         ORDER BY s DESC LIMIT 1",
        "(SELECT 'flt' AS g, 1.5e19 AS s UNION ALL SELECT 'small' AS g, 5 AS s) \
         UNION ALL \
         SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g WHERE wl.g = 'mid' GROUP BY wl.g \
         ORDER BY s DESC LIMIT 1",
    ] {
        let flt_res = db.query(setop_flt_sql).unwrap();
        assert_eq!(flt_res.rows.len(), 1, "{setop_flt_sql}");
        assert_eq!(flt_res.rows[0][0], JsonValue::String("flt".into()), "{setop_flt_sql}");
        assert_eq!(flt_res.rows[0][1], JsonValue::Float(1.5e19), "{setop_flt_sql}");
    }

    let setop_lit = db
        .query(
            "SELECT 'small' AS g, 5 AS s \
             UNION ALL \
             SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g WHERE wl.g = 'huge' GROUP BY wl.g \
             ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(setop_lit.rows.len(), 1);
    assert_eq!(setop_lit.rows[0][0], JsonValue::String("huge".into()));
    assert_eq!(setop_lit.rows[0][1], JsonValue::String(big.to_string()));

    let setop_cast_str = db
        .query(
            "SELECT CAST(10 AS String) AS s \
             UNION ALL \
             SELECT CAST(5 AS String) AS s \
             ORDER BY s DESC",
        )
        .unwrap();
    assert_eq!(setop_cast_str.rows[0][0], JsonValue::String("5".into()));
    assert_eq!(setop_cast_str.rows[1][0], JsonValue::String("10".into()));

    // 3. Outer query over subquery (by name and by ordinal) and over CTE, for both sum(DISTINCT) and plain sum.
    for outer_sql in [
        "SELECT * FROM (SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g) sub ORDER BY s DESC LIMIT 1",
        "SELECT * FROM (SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g) sub ORDER BY 2 DESC LIMIT 1",
        "WITH agg AS (SELECT wl.g, sum(DISTINCT wr.h) AS s FROM wl INNER JOIN wr ON wl.g = wr.g GROUP BY wl.g) SELECT * FROM agg ORDER BY s DESC LIMIT 1",
        "SELECT * FROM (SELECT wl.g, sum(wr_plain.h) AS s FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g GROUP BY wl.g) sub ORDER BY s DESC LIMIT 1",
        "SELECT * FROM (SELECT wl.g, sum(wr_plain.h) AS s FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g GROUP BY wl.g) sub ORDER BY 2 DESC LIMIT 1",
        "WITH agg AS (SELECT wl.g, sum(wr_plain.h) AS s FROM wl INNER JOIN wr_plain ON wl.g = wr_plain.g GROUP BY wl.g) SELECT * FROM agg ORDER BY s DESC LIMIT 1",
    ] {
        let out_res = db.query(outer_sql).unwrap();
        assert_eq!(out_res.rows.len(), 1, "{outer_sql}");
        assert_eq!(out_res.rows[0][0], JsonValue::String("huge".into()), "{outer_sql}");
        assert_eq!(out_res.rows[0][1], JsonValue::String(big.to_string()), "{outer_sql}");
    }

    // 3b. Positional ORDER BY after qualified wildcard (`a.*`) must not shift b.h's wide flag onto a.code.
    db.query("CREATE TABLE qw_a (id Int64, code String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO qw_a VALUES (1, '10'), (2, '9')")
        .unwrap();
    db.query("CREATE TABLE qw_b (id Int64, h UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "qw_b",
            vec![
                BTreeMap::from([
                    ("id".into(), JsonValue::Int(1)),
                    ("h".into(), JsonValue::String(mid.to_string())),
                ]),
                BTreeMap::from([
                    ("id".into(), JsonValue::Int(2)),
                    ("h".into(), JsonValue::String(big.to_string())),
                ]),
            ],
        )
        .unwrap();
    let qw_str_res = db
        .query("SELECT qw_a.*, qw_b.h FROM qw_a INNER JOIN qw_b ON qw_a.id = qw_b.id ORDER BY 2 DESC")
        .unwrap();
    assert_eq!(qw_str_res.rows[0][1], JsonValue::String("9".into()));
    assert_eq!(qw_str_res.rows[1][1], JsonValue::String("10".into()));
    let qw_wide_res = db
        .query("SELECT qw_a.*, qw_b.h FROM qw_a INNER JOIN qw_b ON qw_a.id = qw_b.id ORDER BY 3 DESC")
        .unwrap();
    assert_eq!(qw_wide_res.rows[0][2], JsonValue::String(big.to_string()));
    assert_eq!(qw_wide_res.rows[1][2], JsonValue::String(mid.to_string()));
    let qw_setop_res = db
        .query(
            "SELECT qw_a.*, qw_b.h FROM qw_a INNER JOIN qw_b ON qw_a.id = qw_b.id WHERE qw_a.id = 1 \
             UNION ALL \
             SELECT qw_a.*, qw_b.h FROM qw_a INNER JOIN qw_b ON qw_a.id = qw_b.id WHERE qw_a.id = 2 \
             ORDER BY 2 DESC",
        )
        .unwrap();
    assert_eq!(qw_setop_res.rows[0][1], JsonValue::String("9".into()));
    assert_eq!(qw_setop_res.rows[1][1], JsonValue::String("10".into()));

    // 4. CAST(v AS String) and alias shadowing toString(v) AS v MUST sort lexicographically ("5" > "10").
    let cast_res = db
        .query("SELECT v FROM cast_t ORDER BY CAST(v AS String) DESC")
        .unwrap();
    assert_eq!(cast_res.rows[0][0], JsonValue::Int(5));
    assert_eq!(cast_res.rows[1][0], JsonValue::Int(10));

    for alias_sql in [
        "SELECT toString(v) AS v FROM cast_t ORDER BY v DESC",
        "SELECT * FROM (SELECT toString(v) AS v FROM cast_t) sub ORDER BY v DESC",
    ] {
        let alias_res = db.query(alias_sql).unwrap();
        assert_eq!(alias_res.rows[0][0], JsonValue::String("5".into()), "{alias_sql}");
        assert_eq!(alias_res.rows[1][0], JsonValue::String("10".into()), "{alias_sql}");
    }
    // `SELECT *, toString(v) AS v` emits both original `v` (col 0) and alias `v` (col 1);
    // ORDER BY v DESC must sort by the string alias ("5" > "10").
    let star_alias_res = db
        .query("SELECT *, toString(v) AS v FROM cast_t ORDER BY v DESC")
        .unwrap();
    assert_eq!(star_alias_res.rows[0][0], JsonValue::Int(5));
    assert_eq!(star_alias_res.rows[0][1], JsonValue::String("5".into()));
    assert_eq!(star_alias_res.rows[1][0], JsonValue::Int(10));
    assert_eq!(star_alias_res.rows[1][1], JsonValue::String("10".into()));

    // 5. `eval_order_key` precedence: exact source column `v` beats case-insensitive alias `V`.
    db.query("CREATE TABLE prec_u (v UInt64) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    db.custom_tables()
        .insert_rows(
            "prec_u",
            vec![
                BTreeMap::from([("v".into(), JsonValue::String(mid.to_string()))]),
                BTreeMap::from([("v".into(), JsonValue::String(big.to_string()))]),
            ],
        )
        .unwrap();
    let prec_res = db
        .query("SELECT toString(v) AS V FROM prec_u ORDER BY v DESC")
        .unwrap();
    assert_eq!(prec_res.rows[0][0], JsonValue::String(big.to_string()));
    assert_eq!(prec_res.rows[1][0], JsonValue::String(mid.to_string()));

    // Reverse case: source column `v` is String; case-insensitive alias `V` is UInt64.
    // ORDER BY v DESC must sort by source column `v` lexicographically ("9" > "10").
    db.query("CREATE TABLE prec_s (v String, x UInt64) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    db.query("INSERT INTO prec_s VALUES ('10', 10), ('9', 9)")
        .unwrap();
    let prec_s_res = db
        .query("SELECT CAST(x AS UInt64) AS V FROM prec_s ORDER BY v DESC")
        .unwrap();
    assert_eq!(prec_s_res.rows[0][0], JsonValue::Int(9));
    assert_eq!(prec_s_res.rows[1][0], JsonValue::Int(10));

    drop(db);
}

#[test]
fn apply_level_1_preserves_default_ordering_and_subquery_types() {
    let dir = make_temp_dir("join_apply_level_1");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE l1_u (g String, v UInt64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO l1_u VALUES ('a', 5)").unwrap();

    db.query("CREATE TABLE l1_join_l (k String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO l1_join_l VALUES ('k1')").unwrap();
    db.query("CREATE TABLE l1_join_r (k String, u UInt64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    let mut jrows = Vec::new();
    let mut jr1 = BTreeMap::new();
    jr1.insert("k".into(), JsonValue::String("k1".into()));
    jr1.insert("u".into(), JsonValue::Int(5));
    jrows.push(jr1);
    let mut jr2 = BTreeMap::new();
    jr2.insert("k".into(), JsonValue::String("k1".into()));
    jr2.insert("u".into(), JsonValue::String("10000000000000000006".into()));
    jrows.push(jr2);
    db.custom_tables().insert_rows("l1_join_r", jrows).unwrap();

    // Single-threaded execution is sufficient here because `compare_json_ordered` is unchanged
    // dev code and every apply-level-gated flag is computed on the calling thread before any
    // worker-pool morsel execution.
    {
        let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);

        // 1. Mixed Int/String ORDER BY uses `compare_json_total` at level 1 ("10" < "5").
        let top_res = db
            .query(
                "SELECT x FROM (SELECT 5 AS x UNION ALL SELECT '10' AS x) ORDER BY x LIMIT 1",
            )
            .unwrap();
        assert_eq!(top_res.rows[0][0], JsonValue::String("10".into()));

        // 2. Mixed Int/Float tie (2^53+1 vs 2^53) uses f64 comparison at level 1 (tie preserves input order 'a_int').
        let tie_res = db
            .query(
                "SELECT g FROM (SELECT 'a_int' AS g, 9007199254740993 AS v UNION ALL SELECT 'b_flt' AS g, 9007199254740992.0 AS v) ORDER BY v ASC LIMIT 1",
            )
            .unwrap();
        assert_eq!(tie_res.rows[0][0], JsonValue::String("a_int".into()));

        // 3. UInt64 JOIN column mixing Int(5) and String("10000000000000000006") uses `compare_json_total` at level 1.
        let j_res = db
            .query(
                "SELECT l1_join_r.u FROM l1_join_l INNER JOIN l1_join_r ON l1_join_l.k = l1_join_r.k ORDER BY l1_join_r.u ASC LIMIT 1",
            )
            .unwrap();
        assert_eq!(
            j_res.rows[0][0],
            JsonValue::String("10000000000000000006".into())
        );

        // 3b. Wrapped expression over UInt64 JOIN column also keeps `compare_json_total` at level 1.
        let j_wrap_res = db
            .query(
                "SELECT COALESCE(l1_join_r.u, 0) AS cu FROM l1_join_l INNER JOIN l1_join_r ON l1_join_l.k = l1_join_r.k ORDER BY cu ASC LIMIT 1",
            )
            .unwrap();
        assert_eq!(
            j_wrap_res.rows[0][0],
            JsonValue::String("10000000000000000006".into())
        );

        // 4. Subquery SUM typing and wildcard shadowing removal are gated off at level 1.
        let audit_res = db
            .query("SELECT toTypeName(s) FROM (SELECT sum(v) AS s FROM l1_u)")
            .unwrap();
        assert_eq!(audit_res.rows[0][0], JsonValue::String("UInt8".into()));
        let sh_res = db
            .query("SELECT toTypeName(v) FROM (SELECT *, toString(v) AS v FROM l1_u)")
            .unwrap();
        assert_eq!(sh_res.rows[0][0], JsonValue::String("UInt64".into()));
    }

    // At level 2, the exact same queries use the wide-int SUM type and drop stale wildcard types.
    {
        let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let sum_ty = db
            .query("SELECT toTypeName(s) FROM (SELECT sum(v) AS s FROM l1_u)")
            .unwrap();
        assert_eq!(sum_ty.rows[0][0], JsonValue::String("UInt64".into()));

        let sh_ty = db
            .query("SELECT toTypeName(v) FROM (SELECT *, toString(v) AS v FROM l1_u)")
            .unwrap();
        assert_eq!(sh_ty.rows[0][0], JsonValue::String("String".into()));

        let j_res = db
            .query(
                "SELECT l1_join_r.u FROM l1_join_l INNER JOIN l1_join_r ON l1_join_l.k = l1_join_r.k ORDER BY l1_join_r.u ASC LIMIT 1",
            )
            .unwrap();
        assert_eq!(j_res.rows[0][0], JsonValue::Int(5));

        let j_wrap_res = db
            .query(
                "SELECT COALESCE(l1_join_r.u, 0) AS cu FROM l1_join_l INNER JOIN l1_join_r ON l1_join_l.k = l1_join_r.k ORDER BY cu ASC LIMIT 1",
            )
            .unwrap();
        assert_eq!(j_wrap_res.rows[0][0], JsonValue::Int(5));
    }

    drop(db);
}

#[test]
fn wide_sum_setop_uninferred_branches_and_wrapped_expr_order_by() {
    let dir = make_temp_dir("join_wide_setop_wrapped");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE wl2 (g String) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO wl2 VALUES ('mid'), ('huge'), ('none')")
        .unwrap();
    db.query("CREATE TABLE wr2 (g String, h UInt64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    let mid_lo = 4_749_999_999_999_999_999u64;
    let mid_hi = 4_750_000_000_000_000_001u64;
    let mid = u128::from(mid_lo) + u128::from(mid_hi); // 9_500_000_000_000_000_000 (19 digits)
    let big_lo = 5_000_000_000_000_000_002u64;
    let big_hi = 5_000_000_000_000_000_004u64;
    let big = u128::from(big_lo) + u128::from(big_hi); // 10_000_000_000_000_000_006 (20 digits)
    db.query(&format!(
        "INSERT INTO wr2 VALUES \
         ('mid', {mid_lo}), ('mid', {mid_hi}), \
         ('huge', {big_lo}), ('huge', {big_hi})"
    ))
    .unwrap();
    db.query("CREATE TABLE flt_t (g String, f Float64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO flt_t VALUES ('flt', 1.4e19), ('flt', 1.6e19)")
        .unwrap();
    db.query("CREATE TABLE int_t (g String, n Int64) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO int_t VALUES ('arith', 5)").unwrap();
    db.query("CREATE TABLE str_t (id Int64, code String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO str_t VALUES (1, '10'), (2, '9')")
        .unwrap();

    // 1. Set-op mixing `length(g)` (Int(3)) with wide JOIN sum ("10000000000000000006"):
    //    text order compares "3" > "1..." and returns 'mid'; numeric order returns 'huge'.
    for sql in [
        "SELECT g, length(g) AS s FROM wl2 WHERE g = 'mid' \
         UNION ALL \
         SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g \
         ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g \
         UNION ALL \
         SELECT g, length(g) AS s FROM wl2 WHERE g = 'mid' \
         ORDER BY s DESC LIMIT 1",
        "SELECT g, length(g) AS a FROM wl2 WHERE g = 'mid' \
         UNION ALL \
         SELECT wl2.g, sum(wr2.h) AS b FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g \
         ORDER BY a DESC LIMIT 1",
        "SELECT g, n + 1 AS s FROM int_t \
         UNION ALL \
         SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g \
         ORDER BY s DESC LIMIT 1",
        "SELECT 'nil' AS g, NULL AS s \
         UNION ALL \
         SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g \
         ORDER BY s DESC LIMIT 1",
    ] {
        let res = db.query(sql).unwrap();
        assert_eq!(res.rows.len(), 1, "{sql}");
        assert_eq!(res.rows[0][0], JsonValue::String("huge".into()), "{sql}");
        assert_eq!(res.rows[0][1], JsonValue::String(big.to_string()), "{sql}");
    }

    // 2. Set-op mixing `avg(f)` / arithmetic float (1.5e19) with wide JOIN sum (9.5e18):
    //    text order compares "95..." > "1.5..." and returns 'mid'; numeric order returns 'flt'.
    for sql in [
        "SELECT g, avg(f) AS s FROM flt_t GROUP BY g \
         UNION ALL \
         SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g \
         ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g \
         UNION ALL \
         SELECT g, avg(f) AS s FROM flt_t GROUP BY g \
         ORDER BY s DESC LIMIT 1",
        "SELECT g, avg(f) + 0.0 AS s FROM flt_t GROUP BY g \
         UNION ALL \
         SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g \
         ORDER BY s DESC LIMIT 1",
    ] {
        let res = db.query(sql).unwrap();
        assert_eq!(res.rows.len(), 1, "{sql}");
        assert_eq!(res.rows[0][0], JsonValue::String("flt".into()), "{sql}");
        assert_eq!(res.rows[0][1], JsonValue::Float(1.5e19), "{sql}");
    }

    // 3. Dynamically typed function (`JSONExtract`) whose static type is unknown:
    //    numeric runtime values merge with wide sum; String runtime values preserve text order.
    let dyn_int = db
        .query(
            "SELECT 'dyn' AS g, JSONExtract('{\"v\": 5}', 'v', 'Int64') AS s \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g \
             ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(dyn_int.rows[0][0], JsonValue::String("huge".into()));
    assert_eq!(dyn_int.rows[0][1], JsonValue::String(big.to_string()));

    let dyn_flt = db
        .query(
            "SELECT 'dynf' AS g, JSONExtract('{\"v\": 1.5e19}', 'v', 'Float64') AS s \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g \
             ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(dyn_flt.rows[0][0], JsonValue::String("dynf".into()));
    assert_eq!(dyn_flt.rows[0][1], JsonValue::Float(1.5e19));

    let nested_dyn = db
        .query(
            "(SELECT 'dyn' AS g, JSONExtract('{\"v\": 5}', 'v', 'Int64') AS s \
              UNION ALL \
              SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g) \
             UNION ALL \
             SELECT 'flt' AS g, 1.5e19 AS s \
             ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(nested_dyn.rows[0][0], JsonValue::String("flt".into()));
    assert_eq!(nested_dyn.rows[0][1], JsonValue::Float(1.5e19));

    let dyn_str = db
        .query(
            "SELECT 'dyns' AS g, JSONExtract('{\"v\": \"9\"}', 'v', 'String') AS s \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g \
             ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(dyn_str.rows[0][0], JsonValue::String("dyns".into()));
    assert_eq!(dyn_str.rows[0][1], JsonValue::String("9".into()));

    // 4. Derived-table subqueries and CTEs containing `UNION ALL` propagate merged sort types.
    for sql in [
        "SELECT * FROM (\
             SELECT g, length(g) AS s FROM wl2 WHERE g = 'mid' \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g\
         ) sub ORDER BY s DESC LIMIT 1",
        "WITH u AS (\
             SELECT g, length(g) AS s FROM wl2 WHERE g = 'mid' \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g\
         ) SELECT * FROM u ORDER BY s DESC LIMIT 1",
        "WITH u AS (\
             SELECT 'dyn' AS g, JSONExtract('{\"v\": 5}', 'v', 'Int64') AS s \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g\
         ) SELECT * FROM u ORDER BY s DESC LIMIT 1",
    ] {
        let res = db.query(sql).unwrap();
        assert_eq!(res.rows.len(), 1, "{sql}");
        assert_eq!(res.rows[0][0], JsonValue::String("huge".into()), "{sql}");
        assert_eq!(res.rows[0][1], JsonValue::String(big.to_string()), "{sql}");
    }

    let sub_avg = db
        .query(
            "SELECT * FROM (\
                 SELECT g, avg(f) AS s FROM flt_t GROUP BY g \
                 UNION ALL \
                 SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g\
             ) sub ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(sub_avg.rows[0][0], JsonValue::String("flt".into()));
    assert_eq!(sub_avg.rows[0][1], JsonValue::Float(1.5e19));

    // 5. Wrapped expressions in SELECT / ORDER BY / Window ORDER BY:
    //    `COALESCE`, `IFNULL`, `NULLIF`, `IF`, `CASE`, `multiIf`, dynamic `COALESCE`, `GREATEST`/`LEAST`.
    for sql in [
        "SELECT wl2.g, COALESCE(sum(wr2.h), 5) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, IFNULL(sum(wr2.h), 5) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, NULLIF(sum(wr2.h), 0) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, IF(wl2.g = 'huge', sum(wr2.h), 5) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, IF(wl2.g = 'huge', sum(wr2.h), length(wl2.g)) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, CASE WHEN wl2.g = 'huge' THEN sum(wr2.h) ELSE 5 END AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, multiIf(wl2.g = 'huge', sum(wr2.h), wl2.g = 'mid', length(wl2.g), 5) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT wl2.g, COALESCE(sum(wr2.h), JSONExtract('{\"v\": 5}', 'v', 'Int64')) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        "SELECT * FROM (SELECT wl2.g, sum(wr2.h) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g) sub ORDER BY COALESCE(s, 5) DESC LIMIT 1",
    ] {
        let res = db.query(sql).unwrap();
        assert_eq!(res.rows.len(), 1, "{sql}");
        assert_eq!(res.rows[0][0], JsonValue::String("huge".into()), "{sql}");
        assert_eq!(res.rows[0][1], JsonValue::String(big.to_string()), "{sql}");
    }

    let coal_flt = db
        .query(
            "SELECT wl2.g, COALESCE(sum(wr2.h), 1.5e19) AS s FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g IN ('mid', 'none') GROUP BY wl2.g ORDER BY s DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(coal_flt.rows[0][0], JsonValue::String("none".into()));
    assert_eq!(coal_flt.rows[0][1], JsonValue::Float(1.5e19));

    let setop_coal_flt = db
        .query(
            "SELECT 'flt' AS g, 1.5e19 AS s \
             UNION ALL \
             SELECT wl2.g, sum(wr2.h) AS s FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'mid' GROUP BY wl2.g \
             ORDER BY COALESCE(s, 0) DESC LIMIT 1",
        )
        .unwrap();
    assert_eq!(setop_coal_flt.rows[0][0], JsonValue::String("flt".into()));
    assert_eq!(setop_coal_flt.rows[0][1], JsonValue::Float(1.5e19));

    let gl_res = db
        .query(
            "SELECT wl2.g, GREATEST(sum(wr2.h), 5) AS gt, LEAST(sum(wr2.h), 5) AS lt \
             FROM wl2 INNER JOIN wr2 ON wl2.g = wr2.g WHERE wl2.g = 'huge' GROUP BY wl2.g",
        )
        .unwrap();
    assert_eq!(gl_res.rows[0][1], JsonValue::String(big.to_string()));
    assert_eq!(gl_res.rows[0][2], JsonValue::Int(5));

    let win_wrap = db
        .query(
            "SELECT wl2.g, COALESCE(sum(wr2.h), 5) AS s, rank() OVER (ORDER BY COALESCE(sum(wr2.h), 5) DESC) AS rk \
             FROM wl2 LEFT JOIN wr2 ON wl2.g = wr2.g GROUP BY wl2.g ORDER BY rk ASC",
        )
        .unwrap();
    assert_eq!(win_wrap.rows.len(), 3);
    assert_eq!(win_wrap.rows[0][0], JsonValue::String("huge".into()));
    assert_eq!(win_wrap.rows[0][1], JsonValue::String(big.to_string()));
    assert_eq!(win_wrap.rows[1][0], JsonValue::String("mid".into()));
    assert_eq!(win_wrap.rows[1][1], JsonValue::String(mid.to_string()));
    assert_eq!(win_wrap.rows[2][0], JsonValue::String("none".into()));
    assert_eq!(win_wrap.rows[2][1], JsonValue::Int(5));

    // 6. Controls: wrapped String expressions keep lexicographic ordering ("9" > "10"),
    //    and non-wide Int/String or Int/Float set-ops keep `compare_json_total` ordering.
    let str_coal = db
        .query("SELECT id, COALESCE(code, '0') AS c FROM str_t ORDER BY c DESC")
        .unwrap();
    assert_eq!(str_coal.rows[0][1], JsonValue::String("9".into()));
    assert_eq!(str_coal.rows[1][1], JsonValue::String("10".into()));

    let str_case = db
        .query("SELECT id, CASE WHEN id = 1 THEN '10' ELSE '9' END AS c FROM str_t ORDER BY c DESC")
        .unwrap();
    assert_eq!(str_case.rows[0][1], JsonValue::String("9".into()));
    assert_eq!(str_case.rows[1][1], JsonValue::String("10".into()));

    let non_wide_cnt = db
        .query(
            "SELECT 'a_int' AS g, 9007199254740993 AS v \
             UNION ALL \
             SELECT 'b_flt' AS g, 9007199254740992.0 AS v \
             UNION ALL \
             SELECT 'c_cnt' AS g, count() AS v FROM wl2 \
             ORDER BY v ASC",
        )
        .unwrap();
    assert_eq!(non_wide_cnt.rows.len(), 3);
    assert_eq!(non_wide_cnt.rows[0][0], JsonValue::String("c_cnt".into()));
    assert_eq!(non_wide_cnt.rows[1][0], JsonValue::String("a_int".into()));
    assert_eq!(non_wide_cnt.rows[2][0], JsonValue::String("b_flt".into()));

    drop(db);
}

#[test]
fn vectorized_ctseg_join_empty_sum_if_matches_generic_memtable_path() {
    let dir = make_temp_dir("vj_empty_sum_if_parity");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query(
        "CREATE TABLE sumif_l (id Int64, g String, k Int64, u UInt64) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query("CREATE TABLE sumif_r (id Int64, v Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    db.query(
        "INSERT INTO sumif_l (id, g, k, u) VALUES \
         (1, 'g1', 10, 100), (2, 'g1', 20, 200), (3, 'g2', 30, 300)",
    )
    .unwrap();
    db.query("INSERT INTO sumif_r (id, v) VALUES (1, 1), (2, 1), (3, 1)")
        .unwrap();

    let ungrouped_sql = "SELECT \
        sumIf(a.k, a.k > 999) AS s_col, \
        sumIf(a.k * 2, a.k > 999) AS s_mul, \
        sumIf(1, a.k > 999) AS s_lit, \
        sumIf(a.u, a.k > 999) AS s_u64_col, \
        sumIf(a.u * 2, a.k > 999) AS s_u64_mul, \
        sumIf(b.v, a.k > 999) AS s_right_col, \
        sumIf(b.v * 2, a.k > 999) AS s_right_mul, \
        sumOrNullIf(a.k, a.k > 999) AS s_null \
        FROM sumif_l a INNER JOIN sumif_r b ON a.id = b.id";

    let ungrouped_left_sql = ungrouped_sql.replace("INNER JOIN", "LEFT JOIN");

    let grouped_sql = "SELECT \
        a.g, \
        sumIf(a.k, a.k > 999) AS s_col, \
        sumIf(a.k * 2, a.k > 999) AS s_mul, \
        sumIf(1, a.k > 999) AS s_lit, \
        sumIf(a.k * 2, a.g = 'g1') AS s_mixed \
        FROM sumif_l a INNER JOIN sumif_r b ON a.id = b.id \
        GROUP BY a.g ORDER BY a.g";

    let grouped_left_sql = grouped_sql.replace("INNER JOIN", "LEFT JOIN");

    // Memtable phase.
    let mem_ungrouped = db.query(ungrouped_sql).unwrap();
    let mem_grouped = db.query(grouped_sql).unwrap();

    // Flush tables so INNER JOIN takes the vectorized ctseg join path while LEFT JOIN runs generic eval_agg_expr.
    db.flush().unwrap();

    let fl_ungrouped = db.query(ungrouped_sql).unwrap();
    let fl_ungrouped_generic = db.query(&ungrouped_left_sql).unwrap();
    let fl_grouped = db.query(grouped_sql).unwrap();
    let fl_grouped_generic = db.query(&grouped_left_sql).unwrap();

    assert_eq!(
        mem_ungrouped.rows, fl_ungrouped.rows,
        "ungrouped memtable vs flushed mismatch"
    );
    assert_eq!(
        fl_ungrouped.rows, fl_ungrouped_generic.rows,
        "ungrouped vectorized INNER JOIN vs generic LEFT JOIN mismatch"
    );
    assert_eq!(
        fl_ungrouped.rows[0],
        vec![
            JsonValue::Int(0),
            JsonValue::Float(0.0),
            JsonValue::Float(0.0),
            JsonValue::Int(0),
            JsonValue::Float(0.0),
            JsonValue::Int(0),
            JsonValue::Float(0.0),
            JsonValue::Null,
        ]
    );

    assert_eq!(
        mem_grouped.rows, fl_grouped.rows,
        "grouped memtable vs flushed mismatch"
    );
    assert_eq!(
        fl_grouped.rows, fl_grouped_generic.rows,
        "grouped vectorized INNER JOIN vs generic LEFT JOIN mismatch"
    );
    assert_eq!(
        fl_grouped.rows,
        vec![
            vec![
                JsonValue::String("g1".into()),
                JsonValue::Int(0),
                JsonValue::Float(0.0),
                JsonValue::Float(0.0),
                JsonValue::Int(60),
            ],
            vec![
                JsonValue::String("g2".into()),
                JsonValue::Int(0),
                JsonValue::Float(0.0),
                JsonValue::Float(0.0),
                JsonValue::Float(0.0),
            ],
        ]
    );

    drop(db);
}

#[test]
fn vectorized_ctseg_join_case_mixed_uint64_sum_and_sum_if_match_generic_path() {
    let dir = make_temp_dir("vj_case_mixed_u64_sum");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query(
        "CREATE TABLE case_l (id Int64, g String, k Int64, u UInt64) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query("CREATE TABLE case_r (id Int64, v Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    // Two rows with g = 'x' and u = 5_000_000_000_000_000_001 so their sum exceeds i64::MAX
    // (10_000_000_000_000_000_002), plus a third row with g = 'y' and k = -1 to exercise
    // both `THEN a.u ELSE 5` (UInt64 + nonzero unsigned literal -> UInt64) and
    // `THEN a.u ELSE a.k` (UInt64 + signed Int64 -> Int128).
    db.query(
        "INSERT INTO case_l (id, g, k, u) VALUES \
         (1, 'x', 1, 5000000000000000001), \
         (2, 'x', 2, 5000000000000000001), \
         (3, 'y', -1, 7)",
    )
    .unwrap();
    db.query("INSERT INTO case_r (id, v) VALUES (1, 10), (2, 20), (3, 30)")
        .unwrap();

    db.flush().unwrap();

    // 1. SUM_IF(CASE WHEN a.g = 'x' THEN a.u ELSE 5 END, a.k > 0):
    //    rows 1,2 match (k > 0) -> 5000000000000000001 + 5000000000000000001 = 10000000000000000002.
    //    Also test when ELSE 5 contributes (a.k != 0): 10000000000000000002 + 5 = 10000000000000000007.
    // 2. SUM(CASE WHEN a.g = 'x' THEN a.u ELSE a.k END):
    //    5000000000000000001 + 5000000000000000001 + (-1) = 10000000000000000001 (exact String).
    // 3. SUM_IF(CASE WHEN a.g = 'x' THEN a.u ELSE a.k END, a.k != 0):
    //    same exact String "10000000000000000001".
    let inner_sql = "SELECT \
        sumIf(CASE WHEN a.g = 'x' THEN a.u ELSE 5 END, a.k > 0) AS s_if_lit_pos, \
        sumIf(CASE WHEN a.g = 'x' THEN a.u ELSE 5 END, a.k != 0) AS s_if_lit_all, \
        sum(CASE WHEN a.g = 'x' THEN a.u ELSE a.k END) AS s_signed_mix, \
        sumIf(CASE WHEN a.g = 'x' THEN a.u ELSE a.k END, a.k != 0) AS s_if_signed_mix, \
        sumIf(b.v, a.k > 0) AS s_right \
        FROM case_l a INNER JOIN case_r b ON a.id = b.id";
    let left_sql = inner_sql.replace("INNER JOIN", "LEFT JOIN");

    let vj_res = db.query(inner_sql).unwrap();
    let gen_res = db.query(&left_sql).unwrap();

    assert_eq!(
        vj_res.rows, gen_res.rows,
        "vectorized INNER JOIN must match generic LEFT JOIN on CASE mixed UInt64 sums"
    );
    assert_eq!(
        vj_res.rows[0],
        vec![
            JsonValue::String("10000000000000000002".into()),
            JsonValue::String("10000000000000000007".into()),
            JsonValue::String("10000000000000000001".into()),
            JsonValue::String("10000000000000000001".into()),
            JsonValue::Int(30),
        ]
    );

    // Grouped + ORDER BY wide-int CASE sum must also match generic LEFT JOIN exactly.
    let grp_inner_sql = "SELECT \
        a.g, \
        sum(CASE WHEN a.g = 'x' THEN a.u ELSE a.k END) AS s_mix \
        FROM case_l a INNER JOIN case_r b ON a.id = b.id \
        GROUP BY a.g ORDER BY s_mix DESC";
    let grp_left_sql = grp_inner_sql.replace("INNER JOIN", "LEFT JOIN");

    let vj_grp = db.query(grp_inner_sql).unwrap();
    let gen_grp = db.query(&grp_left_sql).unwrap();
    assert_eq!(vj_grp.rows, gen_grp.rows);
    assert_eq!(
        vj_grp.rows,
        vec![
            vec![
                JsonValue::String("x".into()),
                JsonValue::String("10000000000000000002".into()),
            ],
            vec![JsonValue::String("y".into()), JsonValue::Int(-1)],
        ]
    );

    drop(db);
}

#[test]
fn test_left_join_float_where_int_http_and_native_tcp() {
    let dir = make_temp_dir("lj_float_int_wire");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE TABLE l (id Int64, v1 Float64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("CREATE TABLE r (id Int64, v2 Float64) ENGINE = MergeTree() ORDER BY tuple()")
        .unwrap();
    db.query("INSERT INTO l VALUES (1, 60.0), (2, 70.0)")
        .unwrap();
    db.query("INSERT INTO r VALUES (1, 100.0), (2, 200.0)")
        .unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0"))
        .expect("spawn http");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn tcp");
    let http_addr = http.addr.clone();
    let tcp_addr = tcp.addr;

    let int_sql = "SELECT COUNT(*) AS n, SUM(l.v1) AS s \
                   FROM l AS l LEFT JOIN r AS r ON l.id = r.id WHERE r.v2 > 50";
    let float_sql = "SELECT COUNT(*) AS n, SUM(l.v1) AS s \
                     FROM l AS l LEFT JOIN r AS r ON l.id = r.id WHERE r.v2 > 50.0";

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("l").unwrap();
            db.custom_tables().flush_table("r").unwrap();
        }
        let (_, _, tsv_int) = query_tsv_with_types(&http_addr, int_sql);
        let (_, _, tsv_flt) = query_tsv_with_types(&http_addr, float_sql);
        assert_eq!(tsv_int, tsv_flt, "{phase}: HTTP TSV int vs float literal mismatch");
        assert_eq!(tsv_int.len(), 1, "{phase}: HTTP TSV row count");
        assert_eq!(tsv_int[0][0], "2", "{phase}: HTTP TSV count");
        let s_tsv: f64 = tsv_int[0][1].parse().expect("parse HTTP TSV sum");
        assert!((s_tsv - 130.0).abs() < 1e-9, "{phase}: HTTP TSV sum={s_tsv}");

        let (_, json_int) = query_http_json(&http_addr, int_sql);
        let (_, json_flt) = query_http_json(&http_addr, float_sql);
        assert_eq!(json_int, json_flt, "{phase}: HTTP JSON int vs float literal mismatch");
        assert_eq!(json_int.len(), 1, "{phase}: HTTP JSON row count");
        assert_eq!(json_cell_exact_str(&json_int[0]["n"]), "2", "{phase}: HTTP JSON count");

        let mut client = MinimalNativeTcpClient::connect(tcp_addr);
        let (_, tcp_int) = client.select(int_sql);
        let (_, tcp_flt) = client.select(float_sql);
        assert_eq!(tcp_int, tcp_flt, "{phase}: Native TCP int vs float literal mismatch");
        assert_eq!(tcp_int.len(), 1, "{phase}: Native TCP row count");
        assert_eq!(tcp_int[0][0], "2", "{phase}: Native TCP count");
        let s_tcp: f64 = tcp_int[0][1].parse().expect("parse Native TCP sum");
        assert!((s_tcp - 130.0).abs() < 1e-9, "{phase}: Native TCP sum={s_tcp}");
    }

    drop(tcp);
    drop(http);
    drop(db);
}
