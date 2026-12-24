# Studio security, limits and troubleshooting

[Launch Studio](trajectdb-studio.md) on the same machine as your browser. Keep the browser port on loopback even when TrajectDB runs elsewhere.

## Protect the local session

The [Studio server](https://github.com/future-agi/trajectdb/blob/main/studio/server.py) generates a random launch secret on loopback unless you supply one. The terminal prints a generated secret as **Studio Secret**; a secret you supply is never printed. The browser prompts for the secret on first use and keeps it in session storage. The Studio API and proxy use that secret. Studio does not manage separate user accounts or isolate profiles from other holders of the same secret. Treat terminal output and container logs as sensitive.

A non-loopback listener requires an explicit `TRAJECTDB_STUDIO_SECRET`. Keep Studio behind an authenticating TLS proxy if remote access is necessary. For Docker, [publish to loopback and mount a private volume](trajectdb-studio.md#run-in-docker). The Studio secret and a TrajectDB database key serve different purposes.

## Use a read-only database key

1. Ask the database operator for a dedicated key with no write grant. With the [server's CLI role mapping](https://github.com/future-agi/trajectdb/blob/main/src/engine.rs), the operator can add an entry in the form `reader:<key>` to the private file passed to `trajectdb serve --api-keys-file` at startup. Keep existing required entries. An unnamed first key receives administrative privileges. A newly created reader can read all tables by default, so restrict its table access if needed.
2. In **Servers**, select **X-API-Key**, enter only the key portion, then **Save & Connect**. Run a bounded `SELECT` on a table that the reader is permitted to see.
3. For an additional guard, start a [separate Studio process](trajectdb-studio.md#browse-with-fewer-accidental-writes) with `--read-only`. This flag applies to every connection in that process. Check the terminal's **Mode: READ-ONLY** line. The UI has no mode indicator and may display errors only when you click a write control.

The proxy restricts routes and sends `X-TrajectDB-Read-Only` to the server. Current TrajectDB [checks parsed SQL](https://github.com/future-agi/trajectdb/blob/main/src/query/executor.rs). Common reads include `SELECT`, `SHOW`, `DESCRIBE` and plain `EXPLAIN`. Leading SQL comments can work with this parser. Older prefix-based guards could reject a read that began with `--`. Select just the statement if an older installation rejects a commented template. Never rely on the Studio flag in place of database authorization.

## Limits

The [browser code](https://github.com/future-agi/trajectdb/blob/main/studio/index.html) and [proxy](https://github.com/future-agi/trajectdb/blob/main/studio/server.py) apply different limits. Display caps do not reduce the amount of data fetched.

| Operation | Behavior |
|---|---|
| Run SQL | One statement per run. Studio adds no automatic `LIMIT` and offers no cancel button. Select the part you want and add your own `LIMIT`. |
| Proxy | Buffers the entire response. An upstream socket timeout of 120 seconds can appear as **Unable to reach TrajectDB**. A timeout does not establish that the database stopped the query. |
| Results | Grid displays up to 2,000 filtered rows. JSON view shows the first 1,000 rows. Bar charts sample the first 40 rows and use JavaScript numbers. |
| Export | CSV and JSON use the full returned result, regardless of the grid filter. When column labels repeat (such as `SELECT a.id, b.id` joins), JSON view, the row inspector, and JSON export emit `{columns, rows}` / `{columns, row}` arrays so earlier columns are not overwritten. Markdown copies up to 500 rows to the clipboard. Parquet reruns the selection or full editor through `/api/v1/export/parquet` without `?database=`. Qualify table names explicitly. |
| Imports | Use small files. The browser reads the whole input. Batches of up to 250 rows commit separately. The import is not atomic. |
| Saved SQL & Saved Searches | Studio (up to 60 saved queries and 50 history entries) stores entries in browser `localStorage` **per browser origin**. The built-in `/ui` console (`tdb_ui_saved_searches`, storing named queries with filters and reopening them directly) keeps them in `sessionStorage` for the current tab session only. Neither is persisted server-side or shared across users or devices. |

CSV uses the header for columns. The current parser supports quoted newlines, doubled quotes and CRLF. Numeric strings in numeric columns become SQL numbers. Use String columns to retain leading zeros. JSON arrays and NDJSON use the JSONEachRow decoder, including for nested values. Older browsers may represent large integers as decimal strings. Spreadsheet programs can round long identifiers on CSV import.

If you change databases or servers, Studio checks the destination before sending the next batch. Check the confirmed count and inspect the original destination before retrying. A lost response can leave the final batch's outcome uncertain.

## Troubleshooting

| Symptom | Check |
|---|---|
| **Cannot reach TrajectDB** | Compare **Servers** with the [server bind](https://github.com/future-agi/trajectdb/blob/main/src/bin/trajectdb.rs). The default database HTTP endpoint is `http://127.0.0.1:4318`. Port `5050` serves Studio. A saved profile can override the launch target. |
| Container cannot connect | The container's own loopback is separate. A host-gateway mapping on Linux still needs a reachable host interface. Use the direct Python launcher with a host loopback database. |
| Studio prompts again or returns 401 | Reload and enter the **Studio Secret** from the current terminal, or the secret you configured. A new process generates a new secret unless one is configured. |
| **Connected!** followed by a query 401 | **Test Connection** checks public `/health` only. Check the database key or replace an expired pasted Bearer token. |
| A request returns 403 | Check the saved target, database grants and Studio's process-wide mode. Save a new endpoint before testing it. |
| A profile vanishes after refresh | Check that `TRAJECTDB_STUDIO_HOME` is writable by the Studio user and persists across restarts. The UI can miss a profile-save error. |
| **Statement completed successfully** with no expected rows | Run the [catalog example](trajectdb-studio.md#check-the-connection). Compare it with the same query sent directly to TrajectDB. The proxy excludes the browser's `Accept-Encoding`, but Studio can still interpret a non-JSON success response as an empty result. Check intermediary compression and the response content type before trusting an empty grid. |

## Remove saved data

Studio applies saved credentials on the server and omits token values from the returned profile list. It writes them **unencrypted** in `connections.json`, requesting [file mode `0600`](https://github.com/future-agi/trajectdb/blob/main/studio/server.py) where supported. Uninstalling the launcher leaves this file in place.

Stop Studio. If you want to permanently delete the default profile directory and all its contents, run the following command. For a custom `TRAJECTDB_STUDIO_HOME`, inspect and delete that specific directory separately. The Docker example keeps its own named volume, `trajectdb-studio-home`. Delete that volume separately if you no longer need those profiles.

<!-- illustrative -->
```bash
rm -rf "$HOME/.trajectdb-studio"
```

Tabs, saved queries and history can contain raw SQL, including secret literals. Keep secrets out of SQL. Close other Studio tabs and clear site data for each Studio origin in your browser, including both local storage and session storage. Deleting a profile does not revoke a database key.
