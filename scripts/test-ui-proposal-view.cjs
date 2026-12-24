#!/usr/bin/env node
'use strict';
/*
 * Admin UI proposal view (issue 1002): the diff's responses, effects and
 * state are grouped by what changed, one row per group with its count and
 * first turns and the full cards behind a closed disclosure, and the policy
 * is its outcome and the rules that fired, not JSON. The frames (issue
 * 1067) are a section of their own, grouped the same way, and a diff
 * without them has none. The sample turns (issue 1066) are one row per
 * category, with the turn ids on wrapping lines.
 * Run: node scripts/test-ui-proposal-view.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi } = require('./test-ui-common.cjs');

const policy = {
  outcome: 'deny',
  fired: [
    { name: 'no-new-errors', action: 'deny' },
    { name: 'broken-rule', action: 'require_approval' },
    { name: 'pii-masked-needs-approval', action: 'require_approval', reason: '3 turns could not be verified without personal data' },
  ],
  errors: [{ name: 'broken-rule', message: 'no such key: foo' }],
};
const proposal = {
  id: 'p-1', status: 'rejected', fork: 'p-1', fork_lsn: 9, verified_through_lsn: 300, diff_hash: 'b3:00',
  kinds: [{ kind: 'orders', code_hash: 'b3:01', schema_version: 1 }], unchanged: [], policy, approvals: [], approval_requests: [],
};
const allowed = { ...proposal, status: 'evaluated', policy: { outcome: 'allow', fired: [], errors: [] } };
const review = { ...proposal, status: 'evaluated', policy: { outcome: 'require_approval', fired: [], errors: [] } };
const approval = { diff_hash: review.diff_hash, token_id: 'reviewer', reason: 'Reviewed', verified_through_lsn: 300, lsn: 301, wall_time_ms: 1000 };
const previous = { ...approval, diff_hash: 'b3:02', verified_through_lsn: 290, lsn: 291 };
const answered = { lsn: 290, token_id: '[redacted]', reason: 'Review the original totals', pending: false, command: "kronik approve p-6 --reason '...'" };
const pending = { ...answered, lsn: 301, token_id: `oidc:${'a'.repeat(64)}`, pending: true,
  reason: `Fixes <b>INC-481</b>; the 12 changed totals are expected.\nReceipt: ${'f'.repeat(256)}` };
const cluster = {
  start_shortened: false, end_shortened: true,
  windows: [
    { shard: 0, fork_lsn: 40, to_lsn: 40, verified_through_lsn: 40 },
    { shard: 1, fork_lsn: 19, to_lsn: 26, verified_through_lsn: 26 },
  ],
};
const earlier = {
  ...previous, verified_through_lsn: 40,
  cluster: { start_shortened: true, end_shortened: false, windows: [
    cluster.windows[0], { shard: 1, fork_lsn: 19, to_lsn: 23, verified_through_lsn: 23 },
  ] },
};
const multi = { ...review, id: 'p-9', fork_lsn: 40, verified_through_lsn: 40, cluster,
  approvals: [{ ...previous, lsn: 80, diff_hash: 'b3:01', verified_through_lsn: 35 }, earlier] };
const proposals = [
  proposal,
  { ...multi, id: 'p-2', status: 'running', policy: null, approvals: [], cluster: { ...cluster, windows: [
    cluster.windows[0], { shard: 1, fork_lsn: 19, to_lsn: JSON.rawJSON('9007199254740993'), verified_through_lsn: 19 },
  ] } },
  { ...allowed, id: 'p-3' },
  { ...review, id: 'p-4' },
  { ...review, id: 'p-5', status: 'approved', approvals: [previous, approval] },
  { ...review, id: 'p-6', status: 'approved', approvals: [previous], approval_requests: [answered, pending] },
  { ...review, id: 'p-7', status: 'promoted' },
  { ...review, id: 'p-8', status: 'stale' },
  { ...allowed, id: 'r-1', rebase: { rolled_back_epoch: 2, base_lsn: 9, irreversible_effects: 0 } },
  multi,
];

function response(n, body, status = { prod: 200, fork: 200 }, headers = []) {
  return { root_lsn: 10 + n, route: 'POST /orders/{id}', turn_prod: `main:${10 + n}`, turn_fork: `p-1:r${10 + n}.1`, status, headers, body };
}
// 198 responses whose price and name change, at other list indexes and
// values each and in either order, one at index 57 that fails and one whose
// many fields change: three groups, the last two of one response each.
const responses = Array.from({ length: 198 }, (_, n) => {
  const body = [{ op: 'replace', path: `/items/${n % 7}/price`, prod: n, fork: n + 1 }, { op: 'replace', path: `/items/${(n + 3) % 7}/name`, prod: 'a', fork: 'b' }];
  return response(n, n % 2 ? body.reverse() : body);
});
responses.splice(57, 0, response(199, [{ op: 'replace', path: '', prod: { ok: true }, fork: 'failed' }], { prod: 200, fork: 500 },
  [{ name: 'content-type', prod: ['application/json'], fork: ['text/plain'] }]));
responses.push({ ...response(200, Array.from({ length: 9 }, (_, n) => ({ op: 'add', path: `/f${n}`, prod: null, fork: n }))), route: 'GET /orders/{id}' });
const charge = (n) => ({ change: 'changed', kind: 'http.fetch', method: 'POST', host: 'pay.example', route: '/charge', grounding: 'approximate', turn_prod: `main:${10 + n}`, turn_fork: `p-1:r${10 + n}.1`, fields: [{ field: 'body', prod: 'a', fork: 'b' }] });
const audit = { change: 'added', kind: 'http.fetch', method: 'GET', host: 'audit.example', route: '/log', grounding: 'live', turn_prod: null, turn_fork: 'p-1:r3.1',
  fields: [{ field: 'method', prod: null, fork: 'GET' }, { field: 'url', prod: null, fork: 'https://audit.example/log' }, { field: 'header:accept', prod: null, fork: '*/*' }] };
const counter = (n) => ({ actor: `counter/k${n}`, keys: [{ key: 'n', op: 'set', prod: String(n), fork: String(n + 1) }], sql: [] });
// The rows of a table in primary key order, so their changes in either order.
const notes = (name, ops) => ({ actor: `notes/${name}`, keys: [], sql: ops.map((op, n) => ({ table: 'notes', op, pk: [n], prod: null, fork: { id: n } })) });
const balances = [
  ['9223372036854775806', '9007199254740992', '9007199254740993'],
  ['9223372036854775807', '-9007199254740992', '-9007199254740993'],
  ['-9223372036854775808', '-9223372036854775808', '-9223372036854775807'],
].map(([id, before, after]) => ({
  table: 'balances', op: 'update', pk: [JSON.rawJSON(id)],
  prod: { amount: JSON.rawJSON(before), label: before },
  fork: { amount: JSON.rawJSON(after), label: before },
}));
// Twelve inputs whose chat frame moved its text to /messages/*/body, at
// other positions, list indexes and orders, an open that is refused, an
// input whose frames changed three ways and an SSE event whose fields
// changed: four groups.
const redacted = (n) => ({ redacted: true, subject: 's:2182ef8d17fe', hash: `k:${n}` });
const chat = (n) => {
  const data = [{ op: 'add', path: `/messages/${n % 3}/body`, prod: null, fork: redacted(n) }, { op: 'remove', path: `/messages/${n % 3}/text`, prod: redacted(n), fork: null }];
  return { root_lsn: 1302 + 20 * n, input: 'connection frame WEBSOCKET /chat/{key}/ws', turn_prod: `main:${1302 + 20 * n}`, turn_fork: `p-1:r${1302 + 20 * n}.0`, open: null,
    frames: [{ index: n % 2 ? 2 : 0, change: 'changed', targets: 20, connections: Array.from({ length: 5 }, (_, c) => `c-${c}`), kind: { prod: 'event', fork: 'event' }, event: null, data: n % 2 ? data.reverse() : data }] };
};
const frameInput = (lsn, input, open, frames) => ({ root_lsn: lsn, input, turn_prod: `main:${lsn}`, turn_fork: `p-1:r${lsn}.0`, open, frames });
const frames = {
  inputs: { open: 12, frame: 240, close: 11 }, unchanged: 249, changed: 15, skipped: 2, sent: { prod: 4800, fork: 4790 }, send_now: { recorded: 30, modeled: 1 },
  items: [
    frameInput(1290, 'connection open WEBSOCKET /chat/{key}/ws', { prod: 'accept', fork: 'refuse 403' }, []),
    ...Array.from({ length: 12 }, (_, n) => chat(n)),
    frameInput(1600, 'connection frame WEBSOCKET /chat/{key}/ws', null, [
      { index: 0, change: 'changed', targets: 1, connections: ['c-9'], kind: { prod: 'text', fork: 'binary' }, send_now: { prod: true, fork: false }, event: null, data: [{ op: 'replace', path: '', prod: 'hi', fork: 'aGk=' }] },
      { index: 1, change: 'changed', targets: 1, connections: ['c-9'], kind: { prod: 'close', fork: 'close' }, event: null, data: [], code: { prod: 1000, fork: 1011 } },
      { index: 2, change: 'added', targets: 1, connections: ['c-9'], kind: { prod: null, fork: 'text' }, send_now: { prod: false, fork: true }, event: null, data: [{ op: 'add', path: '', prod: null, fork: 'bye' }] },
    ]),
    frameInput(1700, 'connection open SSE /feed', null, [
      { index: 0, change: 'changed', targets: 1, connections: ['c-7'], kind: { prod: 'event', fork: 'event' }, event: { prod: { event: 'tick', id: '1' }, fork: { event: 'tock', id: '1' } }, data: [] },
    ]),
  ],
};
const band = { p50: 1, p95: 1, p99: 1 };
// A diff lists up to 20 sample turns per category (MAX_SAMPLES).
const sampleIds = (n) => Array.from({ length: 20 }, (_, k) => `p-000000000001:r${n + k}.0`);
const previews = [1, 2].map((n) => ({ turn: `p-000000000001:r${n}.0`, method: 'POST', route: '/orders/{id}', status: 200, outcome: 'ok' }));
const diff = {
  summary: { root_inputs: 205, changed: true }, base: null, code: null, options: { mode: 'both' }, kinds: [], grounding: [], causes: [],
  responses: { changed: 250, unchanged: 5, items: responses },
  frames,
  effects: { added: 1, removed: 0, changed: 2, items: [charge(1), charge(2), audit] },
  // As many entries as the diff lists at most, one for each actor a root
  // input changed: the first root input changed two.
  state: { isolated: Array.from({ length: 200 }, (_, n) => ({ root_lsn: 10 + Math.max(n, 1), ...counter(n % 6) })),
    continuous: [...Array.from({ length: 6 }, (_, n) => counter(n)), notes('a', ['insert', 'update']), notes('b', ['update', 'insert']),
      { actor: 'ledger/a', keys: [], sql: balances },
      { actor: 'media/a', keys: [], sql: [], blobs: [{ op: 'held', hash: `b3s:${'a'.repeat(64)}`, size: 8192, prod: true, fork: false }] }] },
  cumulative: { actors_changed: 8, items: Array.from({ length: 6 }, (_, n) => counter(n)) },
  errors: { introduced: 0, fixed: 0, new_orphans: 0, outcome_unknown: 0, items: [] },
  resources: { fuel: { prod: band, fork: band }, memory: { prod: band, fork: band }, fuel_p99_change: 0, memory_p99_change: 0 },
  samples: { origins: sampleIds(1201), consequences: [], responses_changed: sampleIds(1201), effects_changed: [], errors_introduced: [], synthetic: [], preview: previews },
};

const fixture = require('../docs/design/fixtures/diff-cluster.json');
const clusterDiff = { ...fixture, base: { branch: 'main', fork_lsn: 40, from_lsn: 41, to_lsn: 40, cluster },
  summary: { ...fixture.summary, verified_through_lsn: 40 } };

const READ_LIST = `[...document.querySelectorAll('#view-content tbody tr')].map((row) => row.cells[4].textContent)`;
const READ_POLICY = `(() => {
  const dd = [...document.querySelectorAll('#proposal-detail dt')].find((dt) => dt.textContent === 'policy').nextElementSibling;
  return { first: dd.firstChild.firstChild.textContent, rules: [...dd.querySelectorAll('li')].map((li) => li.textContent) };
})()`;
const READ_GROUPS = `(() => {
  const groups = (id) => [...document.querySelectorAll('#' + id + ' .change-group')].map((group) => ({
    heading: group.querySelector('h3').textContent,
    first: group.querySelector('p').textContent,
    links: group.querySelectorAll('p a').length,
    summary: group.querySelector('summary').textContent,
    whole: group.querySelector('details > p')?.textContent ?? null,
    open: group.querySelector('details').open,
    cards: group.querySelectorAll('details article').length,
  }));
  const state = [...document.querySelectorAll('#view-content section')].filter((s) => s.querySelector('h2').textContent.startsWith('State'));
  return {
    responses: groups('diff-responses'), effects: groups('diff-effects'),
    isolated: [...state[0].querySelectorAll('.change-group h3')].map((h) => h.textContent),
    continuous: [...state[1].querySelectorAll('.change-group h3')].map((h) => h.textContent),
    hold: [...state[1].querySelectorAll('[aria-label="Blob hold changes"] td')].map((cell) => cell.textContent),
    cumulative: [...document.querySelectorAll('#diff-cumulative .change-group h3')].map((h) => h.textContent),
    articles: document.querySelectorAll('#diff-responses article').length,
    isolatedFirst: state[0].querySelector('.change-group p').textContent,
    notes: [...document.querySelectorAll('#view-content section')].filter((s) => s.querySelector(':scope > .notice')).map((s) => s.querySelector('h2').textContent),
    height: Math.round(document.getElementById('diff-responses').getBoundingClientRect().height),
  };
})()`;
const READ_REPLAY = `(() => {
  const label = [...document.querySelectorAll('#diff-summary > dl dt')].find((dt) => dt.innerText === 'replay mode');
  const state = (title) => {
    const area = [...document.querySelectorAll('#view-content > section')].find((s) => s.querySelector('h2').innerText === title);
    const values = area.querySelectorAll('[aria-label="Key-value changes"] td pre');
    return values.length ? [...values].map((value) => JSON.parse(value.textContent).text) : area.querySelector('p').innerText;
  };
  return {
    mode: label?.nextElementSibling.innerText,
    isolated: state('State — isolated replay'), continuous: state('State — continuous replay'),
    count: document.querySelector('#diff-cumulative dd')?.innerText, drift: state('Cumulative drift'),
  };
})()`;
const READ_FRAMES = `(() => {
  const area = document.getElementById('diff-frames');
  const card = area.querySelector('.change-group:nth-of-type(3) article');
  const rows = (caption) => [...[...card.querySelectorAll('table')].find((t) => t.caption.textContent === caption).querySelectorAll('tbody tr')]
    .map((row) => [...row.cells].map((cell) => cell.textContent));
  return {
    after: area.previousElementSibling.id, before: area.nextElementSibling.id,
    counts: [...area.querySelectorAll(':scope > dl dt')].map((dt) => dt.textContent + ': ' + dt.nextElementSibling.textContent),
    groups: [...area.querySelectorAll('.change-group')].map((group) => [group.querySelector('h3').textContent, group.querySelector('p').textContent, group.querySelectorAll('details article').length]),
    card: { heading: card.querySelector('h4').textContent, operations: rows('Changed operations'), contents: rows('Changed frame contents') },
    open: [...area.querySelector('.change-group article').querySelectorAll('dd')].map((dd) => dd.textContent),
  };
})()`;
const READ_SAMPLES = `(() => {
  const area = document.getElementById('diff-samples');
  const lines = (dd) => new Set([...dd.querySelectorAll('li')].map((li) => Math.round(li.getBoundingClientRect().top))).size;
  return {
    rows: [...area.querySelectorAll('dt')].map((dt) => [dt.textContent, dt.nextElementSibling.querySelectorAll('a').length, lines(dt.nextElementSibling)]),
    preview: [...area.querySelectorAll('dt')].find((dt) => dt.textContent === 'preview').nextElementSibling.querySelector('li').textContent,
    height: Math.round(area.getBoundingClientRect().height),
  };
})()`;

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const diffs = new Map([[proposal.id, diff], [multi.id, clusterDiff]]);
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, '')) return;
    const url = new URL(req.url, 'http://127.0.0.1');
    const item = proposals.find((entry) => url.pathname === `/v1/proposals/${entry.id}`);
    const changes = proposals.find((entry) => url.pathname === `/v1/proposals/${entry.id}/diff`);
    const body = url.pathname === '/v1/auth/session' ? { authenticated: true, oidc_enabled: false, scopes: ['read', 'approve', 'promote'], principal: 'fixture-reviewer', csrf_token: null, expires_at_ms: null }
      : url.pathname === '/v1/proposals' ? { proposals }
        : changes ? diffs.get(changes.id) ?? { ...diff, frames: undefined } : item;
    res.writeHead(body ? 200 : 404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body || { error: { code: 'NOT_FOUND', message: url.pathname } }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#proposals`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  const width = (pixels) => page.send('Emulation.setDeviceMetricsOverride', { width: pixels, height: 900, deviceScaleFactor: 1, mobile: false });
  async function loaded(id) {
    const heading = JSON.stringify(id && `Proposal ${id}`);
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      if (await evaluate(`document.getElementById('status')?.textContent === 'Proposals loaded.' && (document.querySelector('#proposal-detail h2')?.textContent ?? null) === ${heading}`)) return;
    }
    throw new Error(`timeout: ${await evaluate(`document.getElementById('status')?.textContent + ' ' + document.getElementById('error')?.textContent`)}`);
  }
  async function openProposal(id) {
    await evaluate(`location.hash = '#proposals/${id}'`);
    await loaded(id);
    assert.ok(await evaluate(`!!document.getElementById('diff-responses')`), `${id} lost its diff`);
    return evaluate(`[...document.querySelectorAll('#view-content form')].map((form) => form.id)`);
  }
  async function readOnly(id, status) {
    assert.deepEqual(await openProposal(id), [], `${status} proposal offers a mutation`);
    const notices = await evaluate(`[...document.querySelectorAll('#view-content > .notice')].map((note) => note.textContent)`);
    assert.equal(notices.length, 1);
    assert.ok(notices[0].includes(status), `notice does not explain the ${status} status`);
  }
  try {
    await width(1280);
    await loaded(null);
    assert.deepEqual(await evaluate(READ_LIST), ['Deny: no-new-errors, broken-rule, pii-masked-needs-approval', '—', 'Allow',
      ...Array(5).fill('Approval required'), 'Allow', 'Approval required']);
    assert.deepEqual(await evaluate(`[...document.querySelectorAll('#view-content tbody tr')].slice(-2).map((row) => row.cells[3].innerText)`), ['300', 'Shard 0: 40']);

    await readOnly('p-1', 'rejected');
    assert.deepEqual(await evaluate(READ_POLICY), { first: 'Deny', rules: [
      'no-new-errors → Deny', 'broken-rule → Approval required',
      'pii-masked-needs-approval → Approval required: 3 turns could not be verified without personal data',
      'broken-rule could not be evaluated, which counts as firing: no such key: foo'] });
    const shown = await evaluate(READ_GROUPS);
    assert.deepEqual(shown.responses, [
      { heading: '198 responses: POST /orders/{id} · status 200 · body replace /items/*/name · body replace /items/*/price', first: 'First turns: main:10 → p-1:r10.1; main:11 → p-1:r11.1; main:12 → p-1:r12.1', links: 6, summary: 'Show the 198 responses', whole: null, open: false, cards: 198 },
      { heading: '1 response: POST /orders/{id} · status 200 → 500 · header content-type changed · body replace (whole body)', first: 'First turns: main:209 → p-1:r209.1', links: 2, summary: 'Show the response', whole: null, open: false, cards: 1 },
      { heading: '1 response: GET /orders/{id} · status 200 · body add /f0 · body add /f1 · body add /f2 · body add /f3 · and 5 more', first: 'First turns: main:210 → p-1:r210.1', links: 2, summary: 'Show the response', open: false, cards: 1,
        whole: 'The whole change: GET /orders/{id} · status 200 · body add /f0 · body add /f1 · body add /f2 · body add /f3 · body add /f4 · body add /f5 · body add /f6 · body add /f7 · body add /f8' },
    ]);
    assert.equal(shown.articles, 200, 'every response keeps its card');
    assert.deepEqual(shown.effects.map((group) => [group.heading, group.links, group.cards]), [
      ['2 effects: changed: http.fetch POST pay.example/charge · grounding approximate · field body', 4, 2],
      ['1 effect: added: http.fetch GET audit.example/log · grounding live', 1, 1],
    ]);
    assert.deepEqual(shown.isolated, ['200 state changes: counter/* · set key n']);
    assert.equal(shown.isolatedFirst, 'First state changes: counter/k0 at root LSN 11; counter/k1 at root LSN 11; counter/k2 at root LSN 12');
    assert.deepEqual(shown.continuous, ['6 actors: counter/* · set key n', '2 actors: notes/* · insert notes · update notes', '1 actor: ledger/* · update balances', '1 actor: media/* · blob held in production only']);
    const rows = await evaluate(`[...document.querySelectorAll('[aria-label="SQL row changes"] tbody tr')]
      .filter((row) => row.cells[0].textContent.startsWith('update: balances'))
      .map((row) => [...row.cells].map((cell) => cell.textContent))`);
    assert.deepEqual(rows, balances.map((row) => [
      `update: balances · primary key ${JSON.stringify(row.pk, null, 2)}`,
      JSON.stringify(row.prod, null, 2), JSON.stringify(row.fork, null, 2),
    ]));
    const full = await evaluate(`document.querySelector('#view-content > details > pre').textContent`);
    const parsed = JSON.parse(full, (_, value, context) =>
      typeof value === 'number' && Math.abs(value) > Number.MAX_SAFE_INTEGER ? JSON.rawJSON(context.source) : value);
    assert.deepEqual(parsed, diff, 'full JSON keeps every value, type and redaction');
    assert.deepEqual(shown.hold, [`held: b3s:${'a'.repeat(64)} (8192 bytes)`, 'true', 'false']);
    assert.deepEqual(shown.cumulative, ['6 actors: counter/* · set key n']);
    // 250 changed responses and 8 cumulative actors, more than listed; the
    // isolated state at the diff's limit, with no count; 3 effects and the
    // continuous state, all listed. The proposal's is the pii:read notice.
    assert.deepEqual(shown.notes, ['Proposal p-1', 'Responses', 'State — isolated replay', 'Cumulative actor changes']);
    // 200 cards were about 80,000 px at this width; the limit leaves room
    // for headings that wrap more with other fonts.
    assert.ok(shown.height < 2000, `responses section is ${shown.height} px`);

    // The frames, after the responses as in the Markdown diff, grouped by
    // the input, the open's answer and each operation's change, kind and
    // data paths, with a path's list index as * and the values left out.
    const frameView = await evaluate(READ_FRAMES);
    assert.deepEqual([frameView.after, frameView.before], ['diff-responses', 'diff-effects']);
    assert.deepEqual(frameView.counts, ['changed: 15', 'unchanged: 249', 'skipped: 2', 'open inputs: 12', 'frame inputs: 240', 'close inputs: 11',
      'sent in production: 4800', 'sent in the fork: 4790', 'send-now answers recorded: 30', 'send-now answers modeled: 1']);
    assert.deepEqual(frameView.groups, [
      ['1 input: connection open WEBSOCKET /chat/{key}/ws · open accept → refuse 403', 'First turns: main:1290 → p-1:r1290.0', 1],
      ['12 inputs: connection frame WEBSOCKET /chat/{key}/ws · changed event: add /messages/*/body, remove /messages/*/text', 'First turns: main:1302 → p-1:r1302.0; main:1322 → p-1:r1322.0; main:1342 → p-1:r1342.0', 12],
      ['1 input: connection frame WEBSOCKET /chat/{key}/ws · added text (send-now) · changed close: code 1000 → 1011 · changed text → binary (send-now → buffered): replace (whole data)', 'First turns: main:1600 → p-1:r1600.0', 1],
      ['1 input: connection open SSE /feed · changed event: event and id fields', 'First turns: main:1700 → p-1:r1700.0', 1],
    ]);
    assert.deepEqual(frameView.card, {
      heading: 'connection frame WEBSOCKET /chat/{key}/ws · root 1600',
      operations: [['0', 'changed', 'text (send-now)', 'binary', '1', 'c-9'], ['1', 'changed', 'close', 'close', '1', 'c-9'], ['2', 'added', '—', 'text (send-now)', '1', 'c-9']],
      contents: [['operation 0: replace (whole data)', '"hi"', '"aGk="'], ['operation 1: close code', '1000', '1011'], ['operation 2: add (whole data)', '—', '"bye"']],
    });
    assert.deepEqual(frameView.open, ['accept', 'refuse 403']);

    // The sample turns, one row per category: 20 turn ids on a few
    // wrapping lines, not one line each, and a preview request's turn with
    // its route on a line of its own.
    const sampled = await evaluate(READ_SAMPLES);
    assert.deepEqual(sampled.rows.map(([category, links]) => [category, links]), [['origins', 20], ['consequences', 0], ['responses changed', 20],
      ['effects changed', 0], ['errors introduced', 0], ['synthetic', 0], ['preview', 2]]);
    // At least two turn ids per line: one per line was the fault (#1066).
    // How many fit depends on the fonts: 20 took 5 lines on a Debian 13
    // host and 7 on GitHub's Ubuntu 24.04 runner.
    for (const [category, ids, lines] of [sampled.rows[0], sampled.rows[2]]) assert.ok(lines * 2 <= ids, `${category}: ${lines} lines for ${ids} turn ids`);
    assert.equal(sampled.rows[6][2], 2, 'a preview request per line');
    assert.equal(sampled.preview, 'p-000000000001:r1.0 · POST /orders/{id} · 200 · ok');
    // 40 turn ids, one per line, were 1,539 px at this width; 524 now on a
    // Debian 13 host, more where the fonts are wider.
    assert.ok(sampled.height < 1000, `sample turns section is ${sampled.height} px`);

    await evaluate(`document.querySelectorAll('.change-group details').forEach((group) => { group.open = true; })`);
    assert.ok(await evaluate(`document.querySelector('#diff-responses article').getBoundingClientRect().height > 0`), 'an opened group shows its cards');
    await width(375);
    await sleep(100);
    assert.ok(await evaluate(`document.documentElement.scrollWidth <= innerWidth`), 'horizontal overflow at 375 px with every group open');

    await width(1280);
    assert.deepEqual(await openProposal('p-3'), ['promote-form'], 'allow needs no approval');
    assert.ok(await evaluate(`!document.getElementById('diff-frames') && !!document.getElementById('diff-effects')`), 'no frames section without frames');
    assert.deepEqual(await openProposal('p-4'), ['approve-form', 'promote-form'], 'the current diff needs approval');
    assert.match(await evaluate(`document.getElementById('approve-effect').innerText`), /and the verified-through LSN to/);
    assert.ok(await evaluate(`!document.querySelector('.replay-windows')`));
    assert.doesNotMatch(await evaluate(`document.getElementById('proposal-detail').innerText`), /approval request/i);
    assert.deepEqual(await openProposal('p-5'), ['promote-form'], 'the current diff already has approval');
    await width(320);
    assert.deepEqual(await openProposal('p-6'), ['approve-form', 'promote-form'], 'only the old diff has approval');
    const requests = await evaluate(`[...document.querySelectorAll('#proposal-detail article')]
      .filter((card) => card.checkVisibility()).map((card) => card.innerText)`);
    assert.equal(requests.length, 2);
    assert.match(requests[0], /Answered approval request/);
    assert.ok(requests[0].includes(answered.token_id) && requests[0].includes(answered.reason));
    assert.match(requests[1], /Pending approval request/);
    assert.ok(requests[1].includes(pending.token_id) && requests[1].includes(pending.reason));
    const wraps = await evaluate(`[...document.querySelectorAll('#proposal-detail article pre')]
      .every((reason) => reason.scrollWidth <= reason.clientWidth) && document.documentElement.scrollWidth <= innerWidth`);
    assert.ok(wraps, 'approval requests must wrap at 320 CSS px');
    await width(1280);
    await readOnly('p-7', 'promoted');
    await readOnly('p-8', 'stale');
    assert.deepEqual(await openProposal('r-1'), ['promote-form']);
    assert.match(await evaluate(`document.querySelector('#view-content > .notice').textContent`), /kronik approve.*--diff-hash/);

    await width(320);
    await evaluate(`location.hash = '#proposals/p-2'`);
    await loaded('p-2');
    assert.deepEqual(await evaluate(`[...document.querySelector('.replay-windows tbody tr:last-child').cells].map((cell) => cell.innerText)`),
      ['1', '19', '9007199254740993', '19']);

    assert.deepEqual(await openProposal('p-9'), ['approve-form', 'promote-form']);
    assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), 'horizontal overflow at 320 CSS px');
    assert.match(await evaluate(`document.getElementById('approve-effect').innerText`), /each shard's verified-through LSN/);
    const coverage = await evaluate(`(() => {
      const windows = [...document.querySelectorAll('.replay-windows')].map((area) => ({
        caption: area.querySelector('caption').innerText,
        rows: [...area.querySelectorAll('tbody tr')].map((row) => [...row.cells].map((cell) => cell.innerText)),
        notices: [...area.querySelectorAll('.notice')].map((note) => note.innerText),
      }));
      const positions = [...document.querySelectorAll('#proposal-detail dt, #diff-summary dt')]
        .filter((dt) => dt.innerText.endsWith('lsn')).map((dt) => dt.nextElementSibling.innerText);
      const approvals = [...document.querySelectorAll('[aria-label="Completed approvals"] tbody tr')].map((row) => row.cells[4].innerText);
      return { windows, positions, approvals };
    })()`);
    assert.deepEqual(coverage.positions, ['Shard 0: 40', 'Shard 0: 40', 'Shard 0: 40']);
    assert.deepEqual(coverage.approvals, ['Shard 0: 35. Per-shard coverage unavailable.', 'Shard 0: 40']);
    assert.deepEqual(coverage.windows, [
      { caption: 'Replay coverage for approval at LSN 291', rows: [['0', '40', '40', '40'], ['1', '19', '23', '23']], notices: ['Replay start shortened for retention or consistency.'] },
      { caption: 'Replay coverage by shard', rows: [['0', '40', '40', '40'], ['1', '19', '26', '26']], notices: ['Replay end shortened for consistency.'] },
    ]);
    await evaluate(`document.querySelector('[aria-label="Completed approvals"]').focus()`);
    const tab = { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 };
    for (const section of ['proposal-detail', 'diff-summary']) {
      await page.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', ...tab });
      await page.send('Input.dispatchKeyEvent', { type: 'keyUp', ...tab });
      assert.ok(await evaluate(`document.activeElement.matches('#${section} .replay-windows [role="region"]:focus-visible')`), `Tab reaches ${section} coverage`);
    }

    const identity = require('../docs/design/fixtures/diff-identity.json');
    const counterChange = require('../docs/design/fixtures/diff-counter-plus-2.json');
    for (const mode of ['isolated', 'continuous', 'both']) {
      for (const example of [identity, counterChange]) {
        const { changed } = example.summary;
        const id = `p-${mode}-${changed ? 'changed' : 'empty'}`;
        proposals.push({ ...allowed, id });
        diffs.set(id, {
          ...example, options: { ...example.options, mode },
          state: {
            isolated: mode === 'continuous' ? [] : example.state.isolated,
            continuous: mode === 'isolated' ? [] : example.state.continuous,
          },
          cumulative: mode === 'isolated' ? identity.cumulative : example.cumulative,
        });
        await openProposal(id);
        const replay = await evaluate(READ_REPLAY);
        const isolated = changed ? ['1', '2'] : 'No state differences.';
        const continuous = changed ? ['100', '200'] : 'No state differences.';
        assert.equal(replay.mode, mode, id);
        assert.deepEqual(replay.isolated, mode === 'continuous' ? 'Not run.' : isolated, id);
        assert.deepEqual(replay.continuous, mode === 'isolated' ? 'Not run.' : continuous, id);
        assert.equal(replay.count, mode === 'isolated' ? undefined : String(example.cumulative.actors_changed), id);
        assert.deepEqual(replay.drift, mode === 'isolated' ? 'Not measured without continuous replay.' : continuous, id);
      }
    }
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok proposal-view');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
