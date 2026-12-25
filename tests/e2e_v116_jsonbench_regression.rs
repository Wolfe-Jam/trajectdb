//! Permanent CI end-to-end regression test for Official JSONBench (`ClickHouse/JSONBench`)
//! recursive `.ctseg` JSON dot-path shredding, lossless reconstruction, TDE compatibility,
//! lexer `$`-key support, sparse-segment residual Bloom soundness, and ALL 5 official queries
//! (`Q1`–`Q5`) with exact parity against row-scan evaluation and `query_cache_hits == 0`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{parse as json_parse, JsonValue};
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::storage::custom_tables::{CustomColType, CustomRow};
use trajectdb::{DbConfig, QueryResult, TrajectDb};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v116_jsonbench_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

const Q1_SQL: &str = "SELECT data.commit.collection AS event, count() AS count FROM bluesky GROUP BY event ORDER BY count DESC;";
const Q2_SQL: &str = "SELECT data.commit.collection AS event, count() AS count, uniqExact(data.did) AS users FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' GROUP BY event ORDER BY count DESC;";
const Q3_SQL: &str = "SELECT data.commit.collection AS event, toHour(fromUnixTimestamp64Micro(data.time_us)) AS hour_of_day, count() AS count FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' AND data.commit.collection IN ('app.bsky.feed.post', 'app.bsky.feed.repost', 'app.bsky.feed.like') GROUP BY event, hour_of_day ORDER BY hour_of_day, event;";
const Q4_SQL: &str = "SELECT data.did::String AS user_id, min(fromUnixTimestamp64Micro(data.time_us)) AS first_post_ts FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' AND data.commit.collection = 'app.bsky.feed.post' GROUP BY user_id ORDER BY first_post_ts ASC LIMIT 3;";
const Q5_SQL: &str = "SELECT data.did::String AS user_id, date_diff('milliseconds', min(fromUnixTimestamp64Micro(data.time_us)), max(fromUnixTimestamp64Micro(data.time_us))) AS activity_span FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' AND data.commit.collection = 'app.bsky.feed.post' GROUP BY user_id ORDER BY activity_span DESC LIMIT 3;";

fn parse_json(s: &str) -> JsonValue {
    json_parse(s).unwrap_or_else(|e| panic!("failed to parse JSON {s}: {e}"))
}

fn open_db(dir: &PathBuf, key_ring: Option<KeyRing>) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.key_ring = key_ring;
    TrajectDb::open(cfg).unwrap()
}

fn row_str(v: &JsonValue) -> Option<&str> {
    match v {
        JsonValue::String(s) => Some(s.as_str()),
        JsonValue::Null => None,
        other => panic!("expected String or Null, got {other:?}"),
    }
}

fn row_i64(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(x) => *x,
        other => panic!("expected Int, got {other:?}"),
    }
}

#[test]
fn test_json_shred_lossless_roundtrip_sql_ndjson_and_tde() {
    let dir = temp_test_dir("lossless_tde");
    let kr_valid = KeyRing::new(1, derive_key_from_secret("v116-jsonbench-tde-master"));
    let kr_wrong = KeyRing::new(1, derive_key_from_secret("v116-jsonbench-tde-wrong"));

    // Carefully crafted JSON objects testing every lossless edge case:
    // - nested objects up to depth 9 (depth 9 stays in residual!)
    // - arrays (`langs`, `facets`)
    // - literal dots in key names (`"a.b"` alongside `"a": {"b": ...}`)
    // - `$`-prefixed key (`commit.record.$type`)
    // - type-overflow (`commit.record.subject` String vs Object; `mixed` Int vs String vs Bool)
    // - explicit JSON `null`, empty object `{}`, booleans, floats, escaped quotes/unicode
    let ndjson_rows: Vec<&str> = vec![
        r#"{"did":"did:plc:u1","time_us":1732206349000167,"kind":"commit","active":true,"score":1.5,"mixed":42,"a.b":"literal_dot","a":{"b":"nested_dot"},"reply":null,"empty_obj":{},"commit":{"operation":"create","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"hello \"world\"\nline2","langs":["en","ja"],"subject":{"cid":"bafy1","uri":"at://u1/post/1"}}},"deep":{"d2":{"d3":{"d4":{"d5":{"d6":{"d7":{"d8":{"d9":"beyond_max_depth"}}}}}}}}}"#,
        r#"{"did":"did:plc:u2","time_us":1732206349500200,"kind":"commit","active":false,"score":2.25,"mixed":"now_a_string","a.b":"literal_dot_2","a":{"b":"nested_dot_2"},"commit":{"operation":"create","collection":"app.bsky.graph.follow","record":{"$type":"app.bsky.graph.follow","subject":"did:plc:u1"}}}"#,
        r#"{"did":"did:plc:u3","time_us":1732206350000300,"kind":"identity","active":true,"score":0.0,"mixed":true,"identity":{"did":"did:plc:u3","handle":"u3.bsky.social","seq":99}}"#,
        r#"{}"#,
    ];

    let sql_insert_json = r#"{"did":"did:plc:u4","time_us":1732206351000400,"kind":"commit","active":true,"score":3.75,"mixed":7,"a.b":"sql_dot","a":{"b":"sql_nested"},"commit":{"operation":"create","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"from_sql_insert","langs":["en"]}}}"#;

    let mut expected_all: Vec<JsonValue> = ndjson_rows.iter().map(|s| parse_json(s)).collect();
    expected_all.push(parse_json(sql_insert_json));
    expected_all.push(JsonValue::Null);

    {
        let db = open_db(&dir, Some(kr_valid.clone()));
        db.query("CREATE TABLE events (data JSON) ENGINE = MergeTree")
            .unwrap();

        // Segment 1: Zero-AST streaming NDJSON bulk shredder
        let slices: Vec<&[u8]> = ndjson_rows.iter().map(|s| s.as_bytes()).collect();
        let seg1 = db
            .ingest_ndjson_json_column_no_wal("events", "data", &slices)
            .unwrap();
        assert!(seg1 >= 1);

        // Segment 2: AST path (`insert_row` + `flush_table`) including a SQL NULL row!
        let mut r1: CustomRow = BTreeMap::new();
        r1.insert("data".to_string(), parse_json(sql_insert_json));
        let mut r2: CustomRow = BTreeMap::new();
        r2.insert("data".to_string(), JsonValue::Null);
        db.custom_tables()
            .insert_rows("events", vec![r1, r2])
            .unwrap();
        db.custom_tables().flush_table("events").unwrap();

        // Verify unquoted `$`-key SQL works (`data.commit.record.$type`)!
        let dollar_res = db
            .query(
                "SELECT data.commit.record.$type AS rec_type, count() AS cnt \
                 FROM events \
                 WHERE data.kind = 'commit' \
                 GROUP BY rec_type \
                 ORDER BY cnt DESC, rec_type ASC;",
            )
            .unwrap();
        assert_eq!(dollar_res.rows.len(), 2);
        assert_eq!(row_str(&dollar_res.rows[0][0]), Some("app.bsky.feed.post"));
        assert_eq!(row_i64(&dollar_res.rows[0][1]), 2);
        assert_eq!(
            row_str(&dollar_res.rows[1][0]),
            Some("app.bsky.graph.follow")
        );
        assert_eq!(row_i64(&dollar_res.rows[1][1]), 1);

        // Verify type-overflowed columns are NOT falsely pushed down (`resolve_json_subcol` == None),
        // while clean columns ARE resolved!
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "did")
                .is_some()
        );
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "commit.record.$type")
                .is_some()
        );
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "mixed")
                .is_none(),
            "type-overflow path 'mixed' must NOT bypass residual!"
        );
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "commit.record.subject")
                .is_none(),
            "type-overflow path 'commit.record.subject' must NOT bypass residual!"
        );

        // Verify 100% lossless `SELECT data` reconstruction across both segments!
        let sel = db.query("SELECT data FROM events;").unwrap();
        assert_eq!(sel.rows.len(), expected_all.len());
        let actual: Vec<JsonValue> = sel.rows.into_iter().map(|mut r| r.remove(0)).collect();
        assert_eq!(actual, expected_all);
        assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    }

    // Reopen under WRONG TDE key must fail closed!
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.query_cache_capacity = 0;
        cfg.key_ring = Some(kr_wrong);
        let bad_open = TrajectDb::open(cfg);
        assert!(
            bad_open.is_err(),
            "reopening TDE-encrypted shredded JSON table with wrong key must fail closed"
        );
    }

    // Reopen under VALID TDE key preserves 100% lossless JSON & fast-agg sub-columns!
    {
        let db = open_db(&dir, Some(kr_valid));
        let sel = db.query("SELECT data FROM events;").unwrap();
        let actual: Vec<JsonValue> = sel.rows.into_iter().map(|mut r| r.remove(0)).collect();
        assert_eq!(actual, expected_all);

        let dollar_res = db
            .query(
                "SELECT data.commit.record.$type AS rec_type, count() AS cnt \
                 FROM events \
                 WHERE data.kind = 'commit' \
                 GROUP BY rec_type \
                 ORDER BY cnt DESC, rec_type ASC;",
            )
            .unwrap();
        assert_eq!(dollar_res.rows.len(), 2);
        assert_eq!(row_str(&dollar_res.rows[0][0]), Some("app.bsky.feed.post"));
        assert_eq!(row_i64(&dollar_res.rows[0][1]), 2);
        assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    }

    let _ = fs::remove_dir_all(&dir);
}

fn build_bluesky_segments() -> (Vec<String>, Vec<String>, Vec<String>) {
    // Timestamps in UTC 2024-11-21:
    // - 14:00:00.000000 UTC = 1_732_197_600_000_000 us
    // - 15:00:00.000000 UTC = 1_732_201_200_000_000 us
    // - 16:00:00.000000 UTC = 1_732_204_800_000_000 us
    const H14: i64 = 1_732_197_600_000_000;
    const H15: i64 = 1_732_201_200_000_000;
    const H16: i64 = 1_732_204_800_000_000;

    let commit_event = |did: &str, time_us: i64, op: &str, col: &str, extra: &str| -> String {
        format!(
            r#"{{"did":"{did}","time_us":{time_us},"kind":"commit","commit":{{"rev":"rev1","operation":"{op}","collection":"{col}","rkey":"rk1","record":{{"$type":"{col}"{extra}}}}}}}"#
        )
    };
    let identity_event = |did: &str, time_us: i64| -> String {
        format!(
            r#"{{"did":"{did}","time_us":{time_us},"kind":"identity","identity":{{"did":"{did}","handle":"h.bsky.social","seq":1}}}}"#
        )
    };
    let account_event = |did: &str, time_us: i64| -> String {
        format!(
            r#"{{"did":"{did}","time_us":{time_us},"kind":"account","account":{{"active":true,"did":"{did}","seq":2}}}}"#
        )
    };

    // Segment 1: commits + identities across hours 14, 15, 16.
    // Carefully construct Q4 (earliest posts) and Q5 (boundary-crossing ms span!):
    // - did:plc:alpha posts at:
    //     min_us = H14 + 100_900 (ms bucket = ...100)
    //     max_us = H14 + 914_100 (ms bucket = ...914) -> boundary diff = 814 ms, elapsed = 813_200 us -> 813 ms!
    //   This directly verifies ClickHouse/DuckDB discrete millisecond boundary semantics!
    // - did:plc:beta posts at:
    //     min_us = H14 + 50_000  (earliest overall!)
    //     max_us = H14 + 550_000 (span = 500 ms)
    // - did:plc:gamma posts at:
    //     min_us = H14 + 75_000  (2nd earliest overall!)
    //     max_us = H14 + 775_200 (span = 700 ms, straddling seg 1 -> seg 2!)
    // - did:plc:delta posts at:
    //     min_us = H14 + 90_000  (3rd earliest overall!)
    //     max_us = H15 + 1_000   (span = 3_599_911 ms? Wait: H15 - H14 = 3_600_000 ms, so
    //                             (H15 + 1_000)/1000 - (H14 + 90_000)/1000 = 3_600_001 - 90 = 3_599_911 ms!)
    let seg1 = vec![
        // Posts (create)
        commit_event("did:plc:beta", H14 + 50_000, "create", "app.bsky.feed.post", r#","text":"beta1""#),
        commit_event("did:plc:gamma", H14 + 75_000, "create", "app.bsky.feed.post", r#","text":"gamma1""#),
        commit_event("did:plc:delta", H14 + 90_000, "create", "app.bsky.feed.post", r#","text":"delta1""#),
        commit_event("did:plc:alpha", H14 + 100_900, "create", "app.bsky.feed.post", r#","text":"alpha1""#),
        commit_event("did:plc:alpha", H14 + 914_100, "create", "app.bsky.feed.post", r#","text":"alpha2""#),
        commit_event("did:plc:eps", H15 + 200_000, "create", "app.bsky.feed.post", r#","text":"eps1""#),
        // Post (delete - MUST be excluded from Q2/Q3/Q4/Q5, INCLUDED in Q1!)
        commit_event("did:plc:beta", H14 + 10_000, "delete", "app.bsky.feed.post", ""),
        // Likes (create) - with subject as Object
        commit_event("did:plc:alpha", H14 + 10_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c1","uri":"u1"}"#),
        commit_event("did:plc:alpha", H14 + 20_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c2","uri":"u2"}"#),
        commit_event("did:plc:beta", H15 + 10_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c3","uri":"u3"}"#),
        commit_event("did:plc:gamma", H16 + 10_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c4","uri":"u4"}"#),
        // Reposts (create)
        commit_event("did:plc:beta", H15 + 30_000, "create", "app.bsky.feed.repost", r#","subject":{"cid":"c5","uri":"u5"}"#),
        // Follows (create) - subject as String (type overflow vs like/repost!)
        commit_event("did:plc:alpha", H14 + 40_000, "create", "app.bsky.graph.follow", r#","subject":"did:plc:beta""#),
        commit_event("did:plc:delta", H15 + 40_000, "create", "app.bsky.graph.follow", r#","subject":"did:plc:alpha""#),
        // Identity (no commit.collection -> NULL group in Q1!)
        identity_event("did:plc:id1", H14 + 5_000),
    ];

    // Segment 2: cross-segment shared DIDs for Q2 uniqExact & Q4/Q5 min/max!
    let seg2 = vec![
        // Posts (create)
        commit_event("did:plc:beta", H14 + 550_000, "create", "app.bsky.feed.post", r#","text":"beta2""#),
        commit_event("did:plc:gamma", H14 + 775_200, "create", "app.bsky.feed.post", r#","text":"gamma2""#),
        commit_event("did:plc:delta", H15 + 1_000, "create", "app.bsky.feed.post", r#","text":"delta2""#),
        commit_event("did:plc:eps", H15 + 200_000, "create", "app.bsky.feed.post", r#","text":"eps2_same_ts""#),
        // Likes (create) - duplicate did:plc:alpha across segments + new did:plc:zeta!
        commit_event("did:plc:alpha", H16 + 50_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c6","uri":"u6"}"#),
        commit_event("did:plc:zeta", H16 + 60_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c7","uri":"u7"}"#),
        // Reposts (create) - same did:plc:beta + new did:plc:eta
        commit_event("did:plc:beta", H15 + 70_000, "create", "app.bsky.feed.repost", r#","subject":{"cid":"c8","uri":"u8"}"#),
        commit_event("did:plc:eta", H16 + 70_000, "create", "app.bsky.feed.repost", r#","subject":{"cid":"c9","uri":"u9"}"#),
        // Follow (delete - included in Q1, excluded from Q2..Q5)
        commit_event("did:plc:gamma", H16 + 80_000, "delete", "app.bsky.graph.follow", ""),
        // Identity (NULL group in Q1)
        identity_event("did:plc:id2", H15 + 5_000),
    ];

    // Segment 3: SPARSE segment with ZERO `commit` events (tests sparse all-NULL virtual column + residual Bloom!)
    let seg3 = vec![
        account_event("did:plc:acc1", H16 + 100_000),
        account_event("did:plc:acc2", H16 + 200_000),
        identity_event("did:plc:id3", H16 + 300_000),
    ];

    (seg1, seg2, seg3)
}

fn assert_q1_to_q5_expected(results: &[QueryResult; 5]) {
    // Q1: 5 groups (post: 11, like: 6, NULL: 5, repost: 3, follow: 3)
    // Wait: let's verify counts:
    //   post: seg1(6 create + 1 delete) + seg2(4 create) = 11
    //   like: seg1(4) + seg2(2) = 6
    //   NULL: seg1(1 id) + seg2(1 id) + seg3(3 acc/id) = 5
    //   repost: seg1(1) + seg2(2) = 3
    //   follow: seg1(2) + seg2(1 delete) = 3
    let q1 = &results[0];
    assert_eq!(q1.rows.len(), 5, "Q1 rows: {:?}", q1.rows);
    assert_eq!(row_str(&q1.rows[0][0]), Some("app.bsky.feed.post"));
    assert_eq!(row_i64(&q1.rows[0][1]), 11);
    assert_eq!(row_str(&q1.rows[1][0]), Some("app.bsky.feed.like"));
    assert_eq!(row_i64(&q1.rows[1][1]), 6);
    assert_eq!(row_str(&q1.rows[2][0]), None, "Q1 must preserve NULL group");
    assert_eq!(row_i64(&q1.rows[2][1]), 5);
    // Rows 3 & 4 tie at count = 3 (`follow` and `repost`)
    let mut tie3: Vec<(Option<&str>, i64)> = q1.rows[3..5]
        .iter()
        .map(|r| (row_str(&r[0]), row_i64(&r[1])))
        .collect();
    tie3.sort();
    assert_eq!(
        tie3,
        vec![
            (Some("app.bsky.feed.repost"), 3),
            (Some("app.bsky.graph.follow"), 3),
        ]
    );

    // Q2: WHERE kind = 'commit' AND commit.operation = 'create'
    //   post: count=10, uniqExact(did)=5 (beta, gamma, delta, alpha, eps)
    //   like: count=6, uniqExact(did)=4 (alpha, beta, gamma, zeta)
    //   repost: count=3, uniqExact(did)=2 (beta, eta)
    //   follow: count=2, uniqExact(did)=2 (alpha, delta)
    let q2 = &results[1];
    assert_eq!(q2.rows.len(), 4, "Q2 rows: {:?}", q2.rows);
    assert_eq!(
        q2.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1]), row_i64(&r[2])))
            .collect::<Vec<_>>(),
        vec![
            (Some("app.bsky.feed.post"), 10, 5),
            (Some("app.bsky.feed.like"), 6, 4),
            (Some("app.bsky.feed.repost"), 3, 2),
            (Some("app.bsky.graph.follow"), 2, 2),
        ]
    );

    // Q3: hour_of_day x event IN (post, repost, like), ORDER BY hour_of_day, event
    //   h=14: like=2, post=7 (seg1: 5 create + seg2: beta2, gamma2)
    //   h=15: like=1, post=3 (seg1: eps1 + seg2: delta2, eps2), repost=2 (seg1: beta + seg2: beta)
    //   h=16: like=3 (seg1: gamma + seg2: alpha, zeta), repost=1 (seg2: eta)
    let q3 = &results[2];
    assert_eq!(
        q3.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1]), row_i64(&r[2])))
            .collect::<Vec<_>>(),
        vec![
            (Some("app.bsky.feed.like"), 14, 2),
            (Some("app.bsky.feed.post"), 14, 7),
            (Some("app.bsky.feed.like"), 15, 1),
            (Some("app.bsky.feed.post"), 15, 3),
            (Some("app.bsky.feed.repost"), 15, 2),
            (Some("app.bsky.feed.like"), 16, 3),
            (Some("app.bsky.feed.repost"), 16, 1),
        ]
    );

    // Q4: earliest 3 post creators (timestamps in ns = us * 1000)
    const H14: i64 = 1_732_197_600_000_000;
    let q4 = &results[3];
    assert_eq!(
        q4.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1])))
            .collect::<Vec<_>>(),
        vec![
            (Some("did:plc:beta"), (H14 + 50_000) * 1_000),
            (Some("did:plc:gamma"), (H14 + 75_000) * 1_000),
            (Some("did:plc:delta"), (H14 + 90_000) * 1_000),
        ]
    );

    // Q5: top 3 activity_span in milliseconds (discrete ms boundary crossings!):
    //   delta: floor((H15 + 1_000)/1000) - floor((H14 + 90_000)/1000) = 3_600_001 - 90 = 3_599_911
    //   alpha: floor((H14 + 914_100)/1000) - floor((H14 + 100_900)/1000) = 914 - 100 = 814 (NOT 813!)
    //   gamma: floor((H14 + 775_200)/1000) - floor((H14 + 75_000)/1000) = 775 - 75 = 700
    let q5 = &results[4];
    assert_eq!(
        q5.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1])))
            .collect::<Vec<_>>(),
        vec![
            (Some("did:plc:delta"), 3_599_911),
            (Some("did:plc:alpha"), 814),
            (Some("did:plc:gamma"), 700),
        ]
    );
}

#[test]
fn test_jsonbench_all_5_official_queries_exact_and_row_scan_parity() {
    let dir = temp_test_dir("q1_to_q5_parity");
    let db = open_db(&dir, None);

    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();
    db.query("CREATE TABLE bluesky_mem (data JSON) ENGINE = MergeTree")
        .unwrap();

    let (seg1, seg2, seg3) = build_bluesky_segments();

    // Ingest 3 segments into `bluesky` via zero-AST streaming shredder
    for seg in [&seg1, &seg2, &seg3] {
        let slices: Vec<&[u8]> = seg.iter().map(String::as_bytes).collect();
        db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
            .unwrap();
    }

    // Insert identical rows into `bluesky_mem` WITHOUT flushing -> guarantees row-scan fallback!
    let mut mem_rows = Vec::new();
    for seg in [&seg1, &seg2, &seg3] {
        for line in seg {
            let mut r: CustomRow = BTreeMap::new();
            r.insert("data".to_string(), parse_json(line));
            mem_rows.push(r);
        }
    }
    db.custom_tables()
        .insert_rows("bluesky_mem", mem_rows)
        .unwrap();

    // Confirm shredded sub-columns resolved across all 3 segments (including sparse Segment 3!)
    for (path, expected_ty) in [
        ("kind", CustomColType::String),
        ("did", CustomColType::String),
        ("time_us", CustomColType::Int64),
        ("commit.operation", CustomColType::String),
        ("commit.collection", CustomColType::String),
    ] {
        let resolved = db
            .custom_tables()
            .resolve_json_subcol("bluesky", "data", path)
            .unwrap_or_else(|| panic!("expected promoted sub-column for path '{path}'"));
        assert_eq!(resolved.col_type, expected_ty);
    }
    assert!(
        db.custom_tables()
            .resolve_json_subcol("bluesky", "data", "commit.record.subject")
            .is_none(),
        "polymorphic commit.record.subject (String vs Object) must not resolve"
    );
    assert!(
        db.custom_tables()
            .resolve_json_subcol("bluesky_mem", "data", "did")
            .is_none(),
        "memtable-resident control table must take row-scan path"
    );

    let queries = [Q1_SQL, Q2_SQL, Q3_SQL, Q4_SQL, Q5_SQL];
    // Expected max distinct column blocks touched per query across 3 segments (proves fast-agg
    // shredded pushdown ran and did NOT fall back to full-table row scan + JSON reconstruction!):
    // - Q1: 1 subcol (`commit.collection`) across 2 non-sparse segs -> <= 2 blocks
    // - Q2: 4 subcols (`kind`, `commit.operation`, `commit.collection`, `did`) across <=3 segs -> <= 12 blocks
    // - Q3: 4 subcols (`kind`, `commit.operation`, `commit.collection`, `time_us`) -> <= 12 blocks
    // - Q4: 5 subcols (`kind`, `commit.operation`, `commit.collection`, `did`, `time_us`) -> <= 15 blocks
    // - Q5: 5 subcols (`kind`, `commit.operation`, `commit.collection`, `did`, `time_us`) -> <= 15 blocks
    // (A full-row-scan fallback would read ALL ~14+ subcols + residual JSON = 40+ blocks!)
    let max_blocks_per_q = [3usize, 12, 12, 15, 15];
    let fast_results: [QueryResult; 5] = std::array::from_fn(|i| {
        db.custom_tables().clear_block_cache();
        let res = db.query(queries[i]).unwrap();
        let (_hits, _misses, _used, entries) = db.custom_tables().block_cache_stats();
        assert!(
            entries <= max_blocks_per_q[i],
            "Q{} read {entries} blocks (expected <= {}), indicating unwanted row-scan fallback!",
            i + 1,
            max_blocks_per_q[i]
        );
        res
    });
    assert_q1_to_q5_expected(&fast_results);

    // Compare every query against row-scan fallback on `bluesky_mem`!
    for (idx, sql) in queries.iter().enumerate() {
        let mem_sql = sql.replace("FROM bluesky", "FROM bluesky_mem");
        let mem_res = db.query(&mem_sql).unwrap();
        if idx == 0 {
            // Q1 has a 2-way tie at count=3; compare sorted sets!
            let mut a = fast_results[idx].rows.clone();
            let mut b = mem_res.rows.clone();
            a.sort_by(|x, y| format!("{x:?}").cmp(&format!("{y:?}")));
            b.sort_by(|x, y| format!("{x:?}").cmp(&format!("{y:?}")));
            assert_eq!(a, b, "Q1 fast-agg vs row-scan mismatch");
        } else {
            assert_eq!(
                fast_results[idx].rows,
                mem_res.rows,
                "Q{} fast-agg vs row-scan mismatch",
                idx + 1
            );
        }
    }

    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_jsonbench_all_5_official_queries_single_segment_fast_lanes() {
    let dir = temp_test_dir("q1_to_q5_single_seg");
    let db = open_db(&dir, None);
    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();

    let (seg1, seg2, seg3) = build_bluesky_segments();
    let mut all_lines: Vec<String> = Vec::new();
    all_lines.extend(seg1);
    all_lines.extend(seg2);
    all_lines.extend(seg3);
    let slices: Vec<&[u8]> = all_lines.iter().map(String::as_bytes).collect();
    db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
        .unwrap();

    let queries = [Q1_SQL, Q2_SQL, Q3_SQL, Q4_SQL, Q5_SQL];
    let results: [QueryResult; 5] = std::array::from_fn(|i| db.query(queries[i]).unwrap());
    assert_q1_to_q5_expected(&results);
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_jsonbench_many_segments_gt_workers_parity() {
    // Regression guard: ingest 24 segments (> typical 16-vCPU worker count) so `num_tasks > max_workers`
    // in `ct_radix_agg.rs` multi-segment Q2/Q3/Q4/Q5 fast paths is always exercised in CI!
    let dir = temp_test_dir("q1_to_q5_24segs");
    let db = open_db(&dir, None);
    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();

    const SEGS: usize = 24;
    const BASE_US: i64 = 1_733_061_600_000_000; // 2024-12-01 14:00:00 UTC
    for s in 0..SEGS {
        let did = format!("did:plc:u{s:02}");
        let ts1 = BASE_US + (s as i64) * 10_000;
        let ts2 = ts1 + ((s as i64) + 1) * 1_000_000;
        let lines = [
            format!(
                r#"{{"did":"{did}","time_us":{ts1},"kind":"commit","commit":{{"operation":"create","collection":"app.bsky.feed.post","record":{{"$type":"app.bsky.feed.post","text":"a"}}}}}}"#
            ),
            format!(
                r#"{{"did":"{did}","time_us":{ts2},"kind":"commit","commit":{{"operation":"create","collection":"app.bsky.feed.post","record":{{"$type":"app.bsky.feed.post","text":"b"}}}}}}"#
            ),
            format!(
                r#"{{"did":"{did}","time_us":{ts1},"kind":"commit","commit":{{"operation":"create","collection":"app.bsky.feed.like"}}}}"#
            ),
        ];
        let slices: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
            .unwrap();
    }

    let q1 = db.query(Q1_SQL).unwrap();
    assert_eq!(row_i64(&q1.rows[0][1]), (SEGS * 2) as i64, "Q1 post count");
    assert_eq!(row_i64(&q1.rows[1][1]), SEGS as i64, "Q1 like count");

    let q2 = db.query(Q2_SQL).unwrap();
    assert_eq!(row_i64(&q2.rows[0][1]), (SEGS * 2) as i64, "Q2 post count");
    assert_eq!(row_i64(&q2.rows[0][2]), SEGS as i64, "Q2 distinct post users");
    assert_eq!(row_i64(&q2.rows[1][1]), SEGS as i64, "Q2 like count");
    assert_eq!(row_i64(&q2.rows[1][2]), SEGS as i64, "Q2 distinct like users");

    let q3 = db.query(Q3_SQL).unwrap();
    let q3_sum: i64 = q3.rows.iter().map(|r| row_i64(&r[2])).sum();
    assert_eq!(q3_sum, (SEGS * 3) as i64, "Q3 total across all 24 segments");

    let q4 = db.query(Q4_SQL).unwrap();
    assert_eq!(q4.rows.len(), 3);
    assert_eq!(row_str(&q4.rows[0][0]), Some("did:plc:u00"));

    let q5 = db.query(Q5_SQL).unwrap();
    assert_eq!(q5.rows.len(), 3);
    assert_eq!(row_str(&q5.rows[0][0]), Some("did:plc:u23"));
    assert_eq!(row_i64(&q5.rows[0][1]), 24_000);

    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn ndjson_long_key_keeps_short_paths() {
    let dir = temp_test_dir("ndjson_long_key_keeps_short_paths");
    let big_key = "a".repeat(70_000);
    let mut lines: Vec<String> = Vec::with_capacity(200);
    lines.push(format!(r#"{{"n":1,"{big_key}":12345}}"#));
    for i in 2..=200 {
        lines.push(format!(r#"{{"n":{i}}}"#));
    }

    {
        let db = open_db(&dir, None);
        db.query("CREATE TABLE t_ndjson_long (data JSON) ENGINE = MergeTree")
            .unwrap();
        let slices: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        db.ingest_ndjson_json_column_no_wal("t_ndjson_long", "data", &slices)
            .unwrap();
    }

    let db = open_db(&dir, None);
    assert!(
        db.custom_tables()
            .resolve_json_subcol("t_ndjson_long", "data", "n")
            .is_some(),
        "short path `n` must stay promoted"
    );
    assert!(
        db.custom_tables()
            .resolve_json_subcol("t_ndjson_long", "data", &big_key)
            .is_none(),
        "70,000-byte key must remain in residual JSON"
    );
    let rows = db.custom_tables().scan_rows("t_ndjson_long", false).unwrap();
    assert_eq!(rows.len(), 200);
    let mut sum_n = 0i64;
    let mut saw_big_key = false;
    for r in &rows {
        let obj = r.get("data").unwrap().as_object().unwrap();
        sum_n += obj.get("n").and_then(|v| v.as_i64()).unwrap();
        if let Some(v) = obj.get(&big_key) {
            assert_eq!(v, &JsonValue::Int(12345));
            saw_big_key = true;
        }
    }
    assert_eq!(sum_n, 200 * 201 / 2);
    assert!(saw_big_key, "row with 70,000-byte key must be preserved intact");
    let _ = fs::remove_dir_all(&dir);
}
