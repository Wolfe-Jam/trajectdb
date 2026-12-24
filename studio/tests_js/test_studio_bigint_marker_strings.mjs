import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const htmlPath = path.resolve(__dirname, '..', 'index.html');
const html = fs.readFileSync(htmlPath, 'utf8');

function extractBlock(startMarker, endMarker) {
  const s = html.indexOf(startMarker);
  assert.notEqual(s, -1, `missing start marker: ${startMarker}`);
  const e = html.indexOf(endMarker, s);
  assert.notEqual(e, -1, `missing end marker: ${endMarker}`);
  return html.slice(s, e);
}

const helpersAndApi = extractBlock('  function authHeaders(', '  // ── Profiles & Connection Heartbeat');

function buildHarness(fetchImpl) {
  const state = { activeDb: 'default' };
  const sandbox = {
    state,
    performance: { now: () => 0 },
    activeProfile: () => ({ id: 'p1', url: 'http://127.0.0.1:4318' }),
    studioHeaders: (x) => x,
    fetch: fetchImpl,
  };
  vm.runInNewContext(
    `${helpersAndApi}\nthis.api = { parseJsonLossless, stringifyJsonLossless, apiFetch, runQueryRaw };`,
    sandbox,
  );
  return sandbox.api;
}

const mkResp = (body, status = 200, contentType = 'application/json') => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: (k) => (k.toLowerCase() === 'content-type' ? contentType : null) },
  text: async () => body,
});

// 1. Stored string starting with Studio's former in-band BigInt marker + non-digits alongside a >2^53 integer
//    must NOT throw or show an empty result.
{
  const rawBody =
    '{"columns":["name","start_ns"],"rows":[["\\u0000__TDB_BIGINT__x",1765700000123456789]],"row_count":1}';
  const api = buildHarness(async () => mkResp(rawBody));
  const res = await api.runQueryRaw('SELECT name, start_ns FROM spans LIMIT 100');
  assert.equal(res.columns.length, 2, `columns lost: ${api.stringifyJsonLossless(res.columns)}`);
  assert.equal(res.rows.length, 1, `rows silently hidden: ${api.stringifyJsonLossless(res.rows)}`);
  assert.equal(typeof res.rows[0][0], 'string');
  assert.equal(res.rows[0][0], '\u0000__TDB_BIGINT__x');
  assert.equal(res.rows[0][1], 1765700000123456789n);
}

// 2. Stored string starting with the former BigInt marker + digits must remain a string, never BigInt.
{
  const rawBody =
    '{"columns":["name","start_ns"],"rows":[["\\u0000__TDB_BIGINT__123",1765700000123456789]],"row_count":1}';
  const api = buildHarness(async () => mkResp(rawBody));
  const res = await api.runQueryRaw('SELECT name, start_ns FROM spans LIMIT 100');
  assert.equal(res.rows.length, 1);
  assert.equal(typeof res.rows[0][0], 'string', `stored string coerced to ${typeof res.rows[0][0]}`);
  assert.equal(res.rows[0][0], '\u0000__TDB_BIGINT__123');
  assert.equal(res.rows[0][1], 1765700000123456789n);
}

// 3. Stored string matching the former stringifyJsonLossless raw-int sentinel must stay a JSON string.
{
  const api = buildHarness(async () => mkResp('{}'));
  const sentinel = '\u0000__TDB_RAW_INT__123__\u0000';
  const encoded = api.stringifyJsonLossless({ s: sentinel, big: 9007199254740993n }, 2);
  const decoded = api.parseJsonLossless(encoded);
  assert.equal(typeof decoded.s, 'string', `sentinel string became ${typeof decoded.s}: ${encoded}`);
  assert.equal(decoded.s, sentinel);
  assert.equal(decoded.big, 9007199254740993n);
}

// 4. An unparseable HTTP 200 response must surface an error rather than returning an empty successful result.
{
  const api = buildHarness(async () => mkResp('<html>unexpected proxy body</html>', 200, 'text/html'));
  await assert.rejects(
    () => api.runQueryRaw('SELECT 1'),
    /Invalid JSON|JSON|parse|Unexpected/i,
    'unparseable HTTP 200 reply must reject instead of returning empty rows',
  );
}

// 5. Positive controls: valid empty DDL reply, deep nesting, safe/unsafe ints, __proto__ key, invalid JSON rejection.
{
  const api = buildHarness(async () => mkResp('{"columns":[],"rows":[],"row_count":0}'));
  const ddl = await api.runQueryRaw('CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id');
  assert.deepEqual(Array.from(ddl.columns), []);
  assert.deepEqual(Array.from(ddl.rows), []);

  const parsed = api.parseJsonLossless(
    '{"safe":9007199254740991,"big":9007199254740992,"neg":-9007199254740993,"flt":1.5,"b":true,"n":null,"__proto__":{"polluted":1}}',
  );
  assert.equal(parsed.safe, 9007199254740991);
  assert.equal(typeof parsed.safe, 'number');
  assert.equal(parsed.big, 9007199254740992n);
  assert.equal(parsed.neg, -9007199254740993n);
  assert.equal(parsed.flt, 1.5);
  assert.equal(parsed.b, true);
  assert.equal(parsed.n, null);
  assert.equal(({}).polluted, undefined, '__proto__ must not mutate Object.prototype');
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, '__proto__'), true);

  // Bare number as object key and leading-zero numbers must still be rejected.
  assert.throws(() => api.parseJsonLossless('{9007199254740993: 1}'), { name: 'SyntaxError' });
  assert.throws(() => api.parseJsonLossless('{"a": 01}'), { name: 'SyntaxError' });
  assert.throws(() => api.parseJsonLossless('{"a": 1,}'), { name: 'SyntaxError' });
}

console.log('test_studio_bigint_marker_strings.mjs: PASS');
