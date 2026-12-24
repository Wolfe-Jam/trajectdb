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

const jsonHelpers = extractBlock('function parseJsonLossless(', 'async function apiFetch(');
const importHelpers = extractBlock('function parseImportRows(', "$('btn-run-import').onclick");
const csvHelper = extractBlock('function parseCsvRecords(', 'function parseImportRows(');

const sandbox = {};
vm.runInNewContext(
  `${jsonHelpers}\n${csvHelper}\n${importHelpers}\nthis.api = { parseJsonLossless, stringifyJsonLossless, parseImportRows, sqlLitForType };`,
  sandbox,
);
const { parseJsonLossless, stringifyJsonLossless, parseImportRows, sqlLitForType } = sandbox.api;

// 1. Query result parsing preserves Int64 values above 2^53 distinctly.
const rawResp = '{"columns":["a","b","neg","safe"],"rows":[[9007199254740992,9007199254740993,-9007199254740993,42]]}';
const parsed = parseJsonLossless(rawResp);
assert.equal(typeof parsed.rows[0][0], 'bigint');
assert.equal(typeof parsed.rows[0][1], 'bigint');
assert.equal(parsed.rows[0][0], 9007199254740992n);
assert.equal(parsed.rows[0][1], 9007199254740993n);
assert.equal(parsed.rows[0][2], -9007199254740993n);
assert.equal(parsed.rows[0][3], 42);
assert.notEqual(parsed.rows[0][0], parsed.rows[0][1]);

// 2. JSON export / inspector emits exact unquoted JSON integer literals.
const objs = [{ a: parsed.rows[0][0], b: parsed.rows[0][1], neg: parsed.rows[0][2], safe: parsed.rows[0][3] }];
const exportedJson = stringifyJsonLossless(objs, 2);
assert.match(exportedJson, /"a": 9007199254740992,/);
assert.match(exportedJson, /"b": 9007199254740993,/);
assert.match(exportedJson, /"neg": -9007199254740993,/);

// 3. JSON-array and NDJSON import preserve exact Int64 SQL literals.
const arrRows = parseImportRows('[{"id":9007199254740992},{"id":9007199254740993}]');
assert.equal(sqlLitForType(arrRows[0].id, 'Int64'), '9007199254740992');
assert.equal(sqlLitForType(arrRows[1].id, 'Int64'), '9007199254740993');

const ndjsonRows = parseImportRows('{"id":9007199254740992}\n{"id":9007199254740993}\n');
assert.equal(sqlLitForType(ndjsonRows[0].id, 'Int64'), '9007199254740992');
assert.equal(sqlLitForType(ndjsonRows[1].id, 'Int64'), '9007199254740993');

// 4. Strings containing big integer text stay strings (not coerced to BigInt).
const strResp = parseJsonLossless('{"s":"9007199254740993","f":1.5e20}');
assert.equal(typeof strResp.s, 'string');
assert.equal(strResp.s, '9007199254740993');
assert.equal(typeof strResp.f, 'number');

// 5. The Ops view prints branch, alert and rollup responses. Their nanosecond timestamps are
//    above 2^53, so apiFetch returns them as BigInt; plain JSON.stringify throws on BigInt and
//    the panels would show "Do not know how to serialize a BigInt" instead of their content.
const escHelper = extractBlock('const esc =', 'const fmtBytes =');
const opsHelper = extractBlock('async function refreshOps(', "$('btn-refresh-ops').onclick");
const opsSandbox = {
  elements: new Map(),
  fixtures: {
    '/api/v1/branches':
      '{"branches":[{"name":"exp-1","created_at_ns":1765700000123456789,"updated_at_ns":1765700000987654321}]}',
    '/api/v1/alerts': '[{"name":"p99-latency","created_ns":1765700000111111111}]',
    '/api/v1/streaming/rollups': '{"rollups":[{"name":"hourly","created_ns":1765700000222222222}]}',
    '/api/v1/lake/external-tables': '{"tables":[]}',
  },
};
vm.runInNewContext(
  `${jsonHelpers}\n${escHelper}\n` +
    "const $ = (id) => { if (!elements.has(id)) elements.set(id, { innerHTML: '', textContent: '' }); return elements.get(id); };\n" +
    "async function apiFetch(p) { if (!(p in fixtures)) throw new Error('unexpected path ' + p); return parseJsonLossless(fixtures[p]); }\n" +
    "async function runQueryRaw() { throw new Error('no SQL endpoint in this test'); }\n" +
    `${opsHelper}\nthis.refreshOps = refreshOps;`,
  opsSandbox,
);
await opsSandbox.refreshOps();
const opsHtml = (id) => {
  const el = opsSandbox.elements.get(id);
  assert.ok(el, `refreshOps never wrote #${id}`);
  return el.innerHTML;
};
assert.equal(opsSandbox.elements.get('ops-br-cnt').textContent, '1');
for (const [id, digits] of [
  ['ops-branches', '1765700000123456789'],
  ['ops-branches', '1765700000987654321'],
  ['ops-cluster', '1765700000111111111'],
  ['ops-rollups', '1765700000222222222'],
]) {
  const html = opsHtml(id);
  assert.ok(html.includes(digits), `#${id} lost ${digits}: ${html}`);
  assert.ok(!html.includes('BigInt'), `#${id} shows a BigInt serialisation error: ${html}`);
}

console.log('test_studio_int64_precision.mjs: PASS');
