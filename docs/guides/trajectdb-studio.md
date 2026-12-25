# TrajectDB Studio (Browser IDE & Explorer)

**TrajectDB Studio** is an independent, pgAdmin-style visual database explorer and power-user SQL IDE that runs right in your browser. It connects to any local or remote TrajectDB server with zero CORS configuration, zero Node/npm build steps, and zero root privileges.

Use Studio to inspect a TrajectDB server, run SQL and import small files. Your browser connects to a local Python process. That process sends requests to TrajectDB.

<!-- illustrative -->
```mermaid
flowchart LR
  Browser["Browser (localhost:5050)"] <--> Proxy["TrajectDB Studio Proxy (server.py)"]
  Proxy <--> Local["Local TrajectDB (:4318)"]
  Proxy <--> Prod["Remote Prod Cluster (HTTPS + API Key / Bearer JWT)"]
  Proxy <--> Staging["Staging Node (read-only database key)"]
```

!!! warning "Keep Studio private"
    Studio is a single-user tool. Keep its port on loopback. Anyone with the Studio secret can use saved connections. Never expose Studio directly to a network. Remote access requires a trusted authenticating proxy and TLS. Use a database key with no write grant for browsing. See [security, limits and troubleshooting](studio-troubleshooting.md).

## Launch Studio

Start TrajectDB using the [quickstart](../getting-started/quickstart.md). Leave it running. Studio needs only the Python 3 standard library, so you can run it directly with no install step. From the repository root in a second terminal, run the following command using [Python 3.9 or newer](https://github.com/future-agi/trajectdb/blob/main/studio/install.sh).

<!-- illustrative -->
```bash
python3 studio/server.py --target http://127.0.0.1:4318 --open
```

Studio opens the [local UI on port 5050](https://github.com/future-agi/trajectdb/blob/main/studio/server.py). If a browser does not open, open the **Browser UI** URL from the terminal. When prompted, enter the **Studio Secret** printed in that terminal. Keep the terminal output private. Press **Ctrl+C** in that terminal to stop Studio.

### Install in one command (macOS / Linux / WSL)

Use a trusted checkout pinned to a reviewed release tag or commit. The [local installer](https://github.com/future-agi/trajectdb/blob/main/studio/install.sh) copies the adjacent files into `~/.local/share/trajectdb-studio/` and writes a `trajectdb-studio` launcher to `~/.local/bin/`, with no root access. Stop any previous Studio process on the same port before launching.

<!-- illustrative -->
```bash
TRAJECTDB_URL=http://127.0.0.1:4318 ./studio/install.sh --launch
```

Without a clone, the installer can also fetch Studio itself once a release is published. Download it for that release tag into a fresh private directory with `dir="$(mktemp -d)"; curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.12.0/studio/install.sh -o "$dir/install.sh"`, inspect the file, then run `bash "$dir/install.sh"`. In this mode it downloads `server.py` and `index.html` for that tag and verifies them against the release's `SHA256SUMS.txt` before installing. The checksum path runs only when the installer's own directory does not already hold both `server.py` and `index.html`. If both are present there, it treats the directory as a checkout and copies them without verification, so do not save the installer to a shared directory such as `/tmp`.

For subsequent launches, use the full path or add `$HOME/.local/bin` to your `PATH`.

<!-- illustrative -->
```bash
"$HOME/.local/bin/trajectdb-studio" --target http://127.0.0.1:4318 --open
```

### Run in Docker

Use this option only if TrajectDB is already reachable from the container. On Linux the host gateway cannot reach a service bound only to the host's loopback address. For the default [TrajectDB bind](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs), run Studio directly on the host. For a remote server, use its trusted HTTPS endpoint.

The [image](https://github.com/future-agi/trajectdb/blob/main/studio/Dockerfile) binds inside the container, so provide a fresh Studio secret. Publish only to host loopback. The named volume preserves profiles in the Studio user's home when the container exits. Protect access to the volume and Docker logs. Studio does not print a configured secret, so the example prints it once. Enter it when the browser prompts.

<!-- illustrative -->
```bash
STUDIO_SECRET="$(openssl rand -hex 32)"
printf 'Studio secret: %s\n' "$STUDIO_SECRET"
docker build -t trajectdb-studio ./studio
docker run --rm -p 127.0.0.1:5050:5050 \
  --add-host=host.docker.internal:host-gateway \
  -v trajectdb-studio-home:/home/studio \
  -e TRAJECTDB_STUDIO_HOME=/home/studio/.trajectdb-studio \
  -e TRAJECTDB_URL=http://host.docker.internal:4318 \
  -e TRAJECTDB_STUDIO_SECRET="$STUDIO_SECRET" \
  trajectdb-studio
```

!!! tip "Reduce accidental writes (`--read-only`)"
    `--read-only` guards against accidental writes from the editor. It is not a security boundary: database authorization is, so browse with a [read-only database key](studio-troubleshooting.md#use-a-read-only-database-key). With the flag, the local proxy forwards only an allowlist of read routes (anything else gets HTTP `403`) and stamps `X-TrajectDB-Read-Only: 1` on every request, so the server rejects write or DDL SQL (`CREATE`, `DROP`, `INSERT`, `ALTER`, `DELETE`) while `SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, and `WITH` still run. If the server does not advertise read-only support, the proxy refuses SQL with `403`. See [browse with fewer accidental writes](#browse-with-fewer-accidental-writes).

## Check the connection

1. Open **Servers**. Choose **None** for an unauthenticated local test database, **X-API-Key** for a database key, or **Bearer Token** to paste a JWT. Studio does not sign in to an identity provider or refresh the token.
2. Set the endpoint and database, then choose **Save & Connect**. Studio accepts the launch target and saved endpoints. Reload to check that the profile persisted.
3. **Test Connection** checks reachability and latency using the public `/health` endpoint. Even **Connected!** leaves credentials unchecked. In **SQL Workbench**, run the following catalog query to check that the server returns data.

<!-- illustrative -->
```sql
-- List a bounded sample of the catalog
SELECT name, engine FROM system.tables ORDER BY name LIMIT 20;
```

On a fresh server the [example test](https://github.com/future-agi/trajectdb/blob/main/scripts/test_studio_docs.py) checks for 20 rows in the grid and a JSON response larger than 512 bytes. An empty grid or an authorization error after a successful health check has [several possible causes](studio-troubleshooting.md#troubleshooting).

## Core Workspaces

### Multi-Server Connection Manager

Click **Servers** in the top bar to save multiple TrajectDB targets (Local, Staging, Production), pick an authentication mode (**None**, **X-API-Key**, or **Bearer Token** to paste a JWT; Studio does not sign in to an identity provider or refresh the token), set a default database, and click **Test Connection** to measure live `/health` round-trip latency before connecting. Saved tokens stay on the Studio host and are injected server-side by the proxy.

### pgAdmin-Style Object Explorer

- **Tables Tree:** Expand any table to inspect columns and data types (`Int64`, `Float64`, `String`, `Date`, `DateTime`, `JSON`, `Array(Float32)`). Hover a table for 1-click **Preview 100 rows (`▶`)**, **Inspect `.ctseg` storage parts (`◫`)**, or **Insert `SELECT` (`SQL`)**.
- **System Catalog:** Instant access to `system.tables`, `system.columns`, `system.parts`, `system.metrics`, `system.settings`, `system.clusters`, `system.functions`, `system.migrations`, and `system.dictionaries`.
- **Saved Queries & History:** Star favorite queries and re-open recent executions with their measured execution time.

### Power-User SQL Workbench

- **Multi-Tab Editor** with live line numbers, `Tab` indentation, SQL formatter, **Catalog Autocomplete** (`Ctrl+Space` for tables, columns, SQL keywords and TrajectDB functions such as `BM25_SCORE`, `COSINE_DISTANCE` and `RRF`), and **8 built-in Power Templates**.
- **Execution Telemetry Strip:** Shows server execution latency (`ms`), row count, and **`segments_scanned` vs `segments_pruned` (%)** so superusers and admin roles without row policies can verify PGM / zone-map pruning on every query (other roles receive `0` for scan counters).
- **4 Result Views & 1-Click Exports:**
    - **Data Grid:** Click headers to sort, instant client-side row filter, click any row to open the **JSON / Vector Row Inspector**.
    - **SVG Charts:** Pick X/Y columns to chart aggregations right inside the result pane. Rows whose Y value is `NULL` or not a finite number are left out of the chart rather than drawn as `0`, and a `NULL` X value is labelled `NULL`.
    - **JSON View:** Pretty-printed raw JSON output.
    - **Exports:** Download **CSV**, **JSON**, or native **Apache Parquet** (via `/api/v1/export/parquet`), or copy a **Markdown Table** to the clipboard.

### Visual Table Designer & Browser Importer

- **Table Designer:** Visually compose `CREATE TABLE` DDL for `MergeTree`, `ReplacingMergeTree`, or `AggregatingMergeTree` with custom `ORDER BY` sort keys and live SQL preview.
- **Browser Data Importer:** Drag-and-drop or paste **CSV**, **NDJSON**, or **JSON arrays** directly into any table with chunked progress reporting.

### Hybrid Vector & BM25 Search Playground

Interactively run and compare **Hybrid `RRF(BM25_SCORE, COSINE_DISTANCE)`**, **Pure BM25 Full-Text**, and **Pure Vector ANN** queries, generate sample vectors, and click **Open SQL in Workbench** to refine the generated SQL.

### Live Observatory & Cluster/Ops Inspector

- **Dashboard:** Auto-refreshing KPI cards (tables, rows, `.ctseg` disk bytes, compressed bytes/row), horizontal table-row and `.ctseg` storage-part breakdown bars, and a filterable live `/metrics` Prometheus viewer.
- **Cluster & Ops:** Manage time-travel branches (`/api/v1/branches`), inspect cluster nodes (`system.clusters`), alerts (`/api/v1/alerts`), streaming rollups (`/api/v1/streaming/rollups`), external lake tables, and `system.settings`.

## Run one statement at a time

Select one statement and press **Cmd/Ctrl+Enter** to run it alone. With no selection, **Run** sends the entire tab. Multiple statements in a single request can produce a trailing-token error.

On a disposable, writable database, try the [sample template](https://github.com/future-agi/trajectdb/blob/main/studio/index.html) under **Power Templates** (**Create Sample MergeTree + Insert + Query**). Select and run each statement one at a time: first `CREATE TABLE`, then `INSERT INTO`, and finally `SELECT`. On a fresh table `eu-west` should come first. Each rerun of the insert appends more rows.

- **Object Explorer** displays a flat table list. Changing the database selector changes the workbench query context but does not filter the list. Columns are cached by table name alone. **Preview 100 rows**, **Inspect parts** and **Insert SELECT** use the table name without its database. Qualify names in the editor when databases share table names.
- **Format** may alter string literals and `--` comments by rewriting whitespace. Review the SQL before running it. **Ctrl+Space** suggests tables, columns and common keywords.
- Click a grid row to inspect it. The elapsed time can include a browser round trip when the server omits timing. CSV and JSON download the query result. Markdown copies to the clipboard. Parquet reruns the selected SQL without the database selector.
- **Tables & Import** accepts CSV, NDJSON and JSON arrays. Use small files. Batches commit independently.
- **Vector & FTS** generates search SQL. **Dashboard** shows storage and metrics. **Cluster & Ops** shows branches, cluster information and settings when available.

Check the [display caps, export behavior and import constraints](studio-troubleshooting.md#limits) before working with a large result.

## Browse with fewer accidental writes

The `--read-only` guard applies to the entire Studio process, including every saved connection. Use a separate port and profile directory to run a second instance. Confirm **Mode: READ-ONLY** in the terminal. The browser still shows write controls.

<!-- illustrative -->
```bash
TRAJECTDB_STUDIO_HOME="$HOME/.trajectdb-studio-browse" \
  python3 studio/server.py --port 5051 --target http://127.0.0.1:4318 --read-only --open
```

This guard helps prevent accidental editor writes. Database authorization is the security boundary. Use a [read-only database key](studio-troubleshooting.md#use-a-read-only-database-key) even with this flag.

Read-only requests never create attestation keys. If the server has no attestation key yet, `SHOW ATTESTATION PUBLIC KEY`, `PROVE TRACE`, `PROVE ERASURE`, `VERIFY PROOF` and `VERIFY COMPLIANCE` return `403` until a writable request has created the key. Without a TDE master key, the server keeps a key it creates in memory only and does not write it to disk. After every restart these statements return `403` again until a writable request creates a new key. A plaintext key file already present under `kms/` is still loaded at startup when no master key is set. With a TDE master key, the key is stored encrypted under `kms/` and loaded at startup.

## CLI Reference

The [Studio server](https://github.com/future-agi/trajectdb/blob/main/studio/server.py) provides these options.

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--host` | `TRAJECTDB_STUDIO_HOST` | `127.0.0.1` | Local bind address. A non-loopback bind (`0.0.0.0` for containers/LAN) requires an explicit secret. |
| `--port` | `TRAJECTDB_STUDIO_PORT` | `5050` | Local browser port |
| `--target` | `TRAJECTDB_URL` | `http://127.0.0.1:4318` | Default TrajectDB HTTP endpoint, matching `trajectdb serve`'s default port. Saved profiles can select a different endpoint. |
| `--secret` | `TRAJECTDB_STUDIO_SECRET` | random per launch | Override the per-launch Studio secret |
| `--open` | — | `false` | Automatically open Studio in your default browser |
| `--read-only` | — | `false` | Restrict proxy routes to read-only ones and request server-side read-only SQL checks |
| `--insecure` | — | `false` | Accept self-signed TLS certificates on target servers (disables upstream certificate verification; avoid for remote databases) |
| `--version` | — | — | Print installed Studio version and exit |

Connection profiles are persisted locally at `~/.trajectdb-studio/connections.json` with `0600` file permissions (override location with `TRAJECTDB_STUDIO_HOME`). Tokens in profiles are not encrypted.

## Power-User Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Cmd / Ctrl + Enter` | Execute selected SQL (or full editor tab) |
| `Shift + Cmd / Ctrl + E` | Run `EXPLAIN` plan for the selected SQL (or full editor tab) |
| `Ctrl + Space` | Trigger table / column / keyword autocomplete |
| `Cmd / Ctrl + K` | Open Command Palette (jump to table, switch view, run action) |
| `/` | Focus Object Explorer filter (outside text inputs) |
| `Ctrl + B` | Collapse / expand Object Explorer sidebar |
| `Alt + T` | Open a new SQL tab. Some macOS keyboards produce a different character with Option+T. Use the new-tab button there. |
| `Esc` | Close active modal or autocomplete popup |

## Uninstall

Stop Studio and run the installer from the checkout.

<!-- illustrative -->
```bash
./studio/install.sh --uninstall
```

Named saved searches in TrajectDB Studio (up to 60 saved queries in the SQL Workbench) are **browser-local per origin** and are not shared across users or devices. The embedded server UI console (`GET /`) keeps its saved searches (`sessionStorage` key `tdb_ui_saved_searches`, storing the query and search filter) for the current browser tab session only, like its API key; they are cleared when the tab closes. Uninstalling Studio leaves saved profiles, unencrypted tokens and browser-local saved SQL in storage. Follow the [separate deletion steps](studio-troubleshooting.md#remove-saved-data) to purge them.
