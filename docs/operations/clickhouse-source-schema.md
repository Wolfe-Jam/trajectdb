# Source schema and mapping

## Step 0. Create tables first

The [migrator](https://github.com/future-agi/trajectdb/blob/main/deploy/migration/clickhouse_to_trajectdb.py) uses the **literal lowercased source name** to choose a mapping. The span and score destinations already exist. Create every custom destination with compatible column names and types before starting. The tool sends `INSERT INTO` using the same table name. It does not rename tables.

The [reserved names](https://github.com/future-agi/trajectdb/blob/main/src/storage/custom_tables.rs) are `spans`, `traces`, `scores`, `annotations`, `users`, `conversations`, `experiments`, `attribute_catalog`, `observations` and `tracer_observation_span`. There is a special physical `traces` creation path. Prefer a distinct companion name to avoid confusion with the built-in rollup. Verify every mapped name against the destination catalog.

For example, create this table in TrajectDB for a same-named ClickHouse source with integer IDs, string values and an increasing version per ID.

<!-- illustrative -->
```sql
CREATE TABLE billing_events (
    id Int64,
    region String,
    updated_at DateTime,
    revision UInt64
) ENGINE = ReplacingMergeTree(revision)
ORDER BY id;
```

See [schema migrations](schema-migrations.md) for applying reviewed DDL.

## Source tables

Copy nonconforming data to a physical staging table with a supported `FINAL` engine, such as `ReplacingMergeTree`. The reader uses `FROM table FINAL`. A normal view or simple alias cannot supply that behavior. Validate that `FINAL` resolves the expected versions and that every cursor is unique within its partition. Duplicate cursors across a page boundary can skip rows.

| Kind | Accepted names | Required columns and ordering |
| --- | --- | --- |
| Span | `spans`, `observations`, `tracer_observation_span`, `tracer_observation_span_v2` | `start_time` and `id` for ordered paging, `trace_id` for identity. The spot-check also reads `model`, `status`, `cost`, `prompt_tokens` and `completion_tokens`. |
| Score | `scores`, `eval_results`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score` | Unique `id` for paging. Supply the target identity, metric name and value. Use `created_at` for cutoff runs. |
| Annotation | `annotations` | Unique `id` for paging. Supply `trace_id`, name, annotator and a label or score. Loads via `/api/v1/scores` with `source = 'HUMAN'`, preserving `id`, `created_at` and `project_id`. Live `NULL`, empty, or all-zero `trace_id` rows without a session use `/api/v1/annotations` with a 32-zero `trace_id`, `annotation_id`, and `created_ns` (dropping `project_id`, encoding boolean-only ratings as `"true"`/`"false"` labels, and reporting them in `zero_trace_annotations`); value-less ratings and rows conflicting with a live target record are left out in `left_out_live` with exit code `2`. Use `created_at` for cutoff runs. |
| Custom | Other simple SQL identifiers such as `billing_events` | The same columns as the target. A unique `id` gives keyset paging. Otherwise the migrator orders by discovered sorting columns or column names and uses offsets. Ensure stable ordering on a frozen source. |

Use one span source per comparison. Avoid ambiguous aliases with different data, especially `id` and `span_id`. The [migrator's timestamp map](https://github.com/future-agi/trajectdb/blob/main/deploy/migration/clickhouse_to_trajectdb.py) uses `created_at` for `traces`, `first_seen` for `end_users` and `persisted_at` for `trajectory_items`. For a custom table without a known timestamp mapping, use `--cutoff-ts-col updated_at` if that is its actual time column. The override applies to all selected tables, so split runs when columns differ.

## Column map

[Mapping functions](https://github.com/future-agi/trajectdb/blob/main/deploy/migration/clickhouse_to_trajectdb.py) prefer many native destination fields when both names are present. Validate values before loading. Missing or invalid timestamps can produce a current-time fallback on spans, and bad amounts or token counts can become zero.

| ClickHouse source | TrajectDB destination | Transformation |
| --- | --- | --- |
| `id`, `trace_id` | `span_id`, `trace_id` | `span_id` takes precedence. Hex IDs of canonical length lose hyphens and use lowercase. |
| `start_time`, `end_time` | `start_ns`, `end_ns` | Converted to epoch nanoseconds. An absent end can be derived from `latency_ms`. |
| `cost` | `cost_usd` | Numeric conversion. Confirm the input currency. |
| `prompt_tokens`, `completion_tokens` | `input_tokens`, `output_tokens` | Negative counts become zero. |
| `end_user_id`, `trace_session_id` | `user_id`, `session_id` | Explicit destination fields take precedence. |
| `status` | `status` | Normalized to `OK`, `ERROR` or `UNSET`. |
| `input`, `output` | `input_text`, `input_messages`, `output_text` | Recognized message lists become structured messages, plain input becomes a user message. |
| `attributes_extra`, `resource_attrs`, `metadata`, `attrs_string`, `attrs_number`, `attrs_bool` | `attributes` | Maps merge by key. Check collisions and scalar types. |
| `_peerdb_version`, `_peerdb_is_deleted` | `_version`, `is_deleted` | Explicit version and delete fields take precedence. |
| Score / annotation `id`, `created_at`, `output_float`, `output_bool`, `output_str` | `score_id`, `created_ns`, `value_num`, `value_bool`, `value_cat` | Preserves source ID, timestamp, tenant project and delete flags for both eval and human rows. Identical `(score_id, trace_id, span_id, name, project_id)` entries across `scores` and `annotations` converge into one TrajectDB row (while `--shadow-diff` sums both source tables). |

## Limits

Compare typed values and payloads on an isolated subset before starting the [backfill](production-cutover-runbook.md). A successful write alone cannot reveal normalization errors.

## Not supported

The script does not infer a span schema from column names. Renaming an arbitrary event table to `spans` without the required columns will not work.
