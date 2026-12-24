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

const jsonHelpers = extractBlock('  function authHeaders(', '  async function apiFetch(');
const renderBlock = extractBlock('  function renderResult()', '  // ── Zero-Dependency SVG Charting');
const exportBlock = extractBlock("  $('btn-exp-csv').onclick =", "  $('btn-exp-md').onclick =");

function buildHarness() {
  const elements = new Map();
  const makeEl = (id) => {
    const listeners = new Map();
    const classes = new Set();
    return {
      id,
      innerHTML: '',
      textContent: '',
      value: '',
      dataset: {},
      onclick: null,
      classList: {
        add: (c) => classes.add(c),
        remove: (c) => classes.delete(c),
        contains: (c) => classes.has(c),
      },
      addEventListener: (type, fn) => {
        (listeners.get(type) || listeners.set(type, []).get(type)).push(fn);
      },
      _emit: (type, ev) => {
        for (const fn of listeners.get(type) || []) fn(ev);
      },
    };
  };
  const $ = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };
  const downloads = [];
  const toasts = [];
  const state = {
    activeDb: 'default',
    resView: 'grid',
    sortCol: -1,
    sortAsc: true,
    lastResult: null,
  };
  const esc = (s) =>
    String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  const unesc = (s) =>
    s
      .replace(/&quot;/g, '"')
      .replace(/&gt;/g, '>')
      .replace(/&lt;/g, '<')
      .replace(/&amp;/g, '&');
  const fmtNum = (n) => String(n);
  const sandbox = {
    state,
    $,
    esc,
    fmtNum,
    studioHeaders: (x) => x,
    downloadBlob: (name, content, mime) => downloads.push({ name, content, mime }),
    toast: (msg, kind) => toasts.push({ msg, kind }),
    renderSvgChart: () => {},
    navigator: { clipboard: { writeText: () => {} } },
  };
  vm.runInNewContext(
    `${jsonHelpers}\n${renderBlock}\n${exportBlock}\nthis.api = { parseJsonLossless, stringifyJsonLossless, renderResult };`,
    sandbox,
  );
  return { elements, downloads, toasts, state, unesc, api: sandbox.api, $ };
}

function extractPreText(htmlOut, unesc) {
  const m = htmlOut.match(/<pre[^>]*>([\s\S]*?)<\/pre>/);
  assert.ok(m, `expected <pre> block in JSON view, got: ${htmlOut}`);
  return unesc(m[1]);
}

function toHost(v) {
  if (Array.isArray(v)) return Array.from(v, toHost);
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = toHost(val);
    return out;
  }
  return v;
}

function collectValuesForColumn(parsedRaw, colName, isSingleRow) {
  const parsed = toHost(parsedRaw);
  if (Array.isArray(parsed)) {
    return parsed.map((rowObj) =>
      Object.entries(rowObj)
        .filter(([k]) => k === colName || k.startsWith(`${colName}_`))
        .map(([, v]) => v),
    );
  }
  if (parsed && typeof parsed === 'object' && Array.isArray(parsed.columns)) {
    const idxs = [];
    parsed.columns.forEach((c, i) => {
      if (c === colName) idxs.push(i);
    });
    if (isSingleRow && Array.isArray(parsed.row)) {
      return [idxs.map((i) => parsed.row[i])];
    }
    if (Array.isArray(parsed.rows)) {
      return parsed.rows.map((r) => idxs.map((i) => r[i]));
    }
  }
  if (isSingleRow && parsed && typeof parsed === 'object') {
    return [
      Object.entries(parsed)
        .filter(([k]) => k === colName || k.startsWith(`${colName}_`))
        .map(([, v]) => v),
    ];
  }
  assert.fail(`unexpected JSON structure: ${JSON.stringify(parsed)}`);
}

// 1. Duplicate column labels (e.g. SELECT a.id, b.id FROM a JOIN b) must preserve both values
//    in JSON view, row inspector, and JSON export.
{
  const h = buildHarness();
  h.state.lastResult = {
    sql: 'SELECT a.id, b.id FROM a JOIN b ON a.k = b.k',
    columns: ['id', 'id'],
    rows: [
      [1, 100],
      [2, 200],
    ],
    elapsed_ms: 1.2,
  };

  // 1a. JSON view
  h.state.resView = 'json';
  h.api.renderResult();
  const jsonViewRaw = extractPreText(h.$('res-main').innerHTML, h.unesc);
  const jsonViewParsed = h.api.parseJsonLossless(jsonViewRaw);
  assert.deepEqual(
    collectValuesForColumn(jsonViewParsed, 'id', false),
    [
      [1, 100],
      [2, 200],
    ],
    `JSON view lost duplicate column values: ${jsonViewRaw}`,
  );

  // 1b. Row inspector (click row 0)
  h.state.resView = 'grid';
  h.api.renderResult();
  h.$('res-main')._emit('click', {
    target: {
      closest: (sel) => (sel === 'tr[data-row-idx]' ? { dataset: { rowIdx: '0' } } : null),
    },
  });
  const inspRaw = h.$('insp-pre').textContent;
  const inspParsed = h.api.parseJsonLossless(inspRaw);
  assert.deepEqual(
    collectValuesForColumn(inspParsed, 'id', true),
    [[1, 100]],
    `Row inspector lost duplicate column value: ${inspRaw}`,
  );

  // 1c. JSON export
  h.$('btn-exp-json').onclick();
  assert.equal(h.downloads.length, 1);
  assert.equal(h.downloads[0].name, 'trajectdb_export.json');
  const exportParsed = h.api.parseJsonLossless(h.downloads[0].content);
  assert.deepEqual(
    collectValuesForColumn(exportParsed, 'id', false),
    [
      [1, 100],
      [2, 200],
    ],
    `JSON export lost duplicate column values: ${h.downloads[0].content}`,
  );
}

// 2. Duplicate labels with > 2^53 BigInt values preserve exact digits across all three sinks.
{
  const h = buildHarness();
  h.state.lastResult = {
    sql: 'SELECT a.id, b.id, a.tag FROM a JOIN b ON a.k = b.k',
    columns: ['id', 'id', 'tag'],
    rows: [[9007199254740992n, 9007199254740993n, 'ok']],
    elapsed_ms: 0.5,
  };

  h.state.resView = 'json';
  h.api.renderResult();
  const viewText = extractPreText(h.$('res-main').innerHTML, h.unesc);
  assert.ok(viewText.includes('9007199254740992'), `JSON view missing first BigInt: ${viewText}`);
  assert.ok(viewText.includes('9007199254740993'), `JSON view missing second BigInt: ${viewText}`);

  h.$('res-main')._emit('click', {
    target: {
      closest: (sel) => (sel === 'tr[data-row-idx]' ? { dataset: { rowIdx: '0' } } : null),
    },
  });
  const inspText = h.$('insp-pre').textContent;
  assert.ok(inspText.includes('9007199254740992'), `Inspector missing first BigInt: ${inspText}`);
  assert.ok(inspText.includes('9007199254740993'), `Inspector missing second BigInt: ${inspText}`);

  h.$('btn-exp-json').onclick();
  const expText = h.downloads[0].content;
  assert.ok(expText.includes('9007199254740992'), `Export missing first BigInt: ${expText}`);
  assert.ok(expText.includes('9007199254740993'), `Export missing second BigInt: ${expText}`);
}

// 3. Positive control: unique column names continue emitting row objects identically.
{
  const h = buildHarness();
  h.state.lastResult = {
    sql: 'SELECT id, name FROM t',
    columns: ['id', 'name'],
    rows: [
      [1, 'alpha'],
      [2, 'beta'],
    ],
    elapsed_ms: 0.4,
  };

  h.state.resView = 'json';
  h.api.renderResult();
  const viewParsed = toHost(h.api.parseJsonLossless(extractPreText(h.$('res-main').innerHTML, h.unesc)));
  assert.deepEqual(viewParsed, [
    { id: 1, name: 'alpha' },
    { id: 2, name: 'beta' },
  ]);

  h.$('res-main')._emit('click', {
    target: {
      closest: (sel) => (sel === 'tr[data-row-idx]' ? { dataset: { rowIdx: '0' } } : null),
    },
  });
  assert.deepEqual(toHost(h.api.parseJsonLossless(h.$('insp-pre').textContent)), { id: 1, name: 'alpha' });

  h.$('btn-exp-json').onclick();
  assert.deepEqual(toHost(h.api.parseJsonLossless(h.downloads[0].content)), [
    { id: 1, name: 'alpha' },
    { id: 2, name: 'beta' },
  ]);
}

console.log('test_studio_duplicate_columns_json.mjs: PASS');
