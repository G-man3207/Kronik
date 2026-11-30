#!/usr/bin/env node
'use strict';
/*
 * Admin UI proposal view (issue 1002): the policy is its outcome and the
 * rules that fired, not JSON.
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
  id: 'p-1', status: 'evaluated', fork: 'p-1', fork_lsn: 9, verified_through_lsn: 300, diff_hash: 'b3:00',
  kinds: [{ kind: 'orders', code_hash: 'b3:01', schema_version: 1 }], unchanged: [], policy, approvals: [], approval_requests: [],
};
const proposals = [
  proposal,
  { ...proposal, id: 'p-2', status: 'running', policy: null },
  { ...proposal, id: 'p-3', policy: { outcome: 'allow', fired: [], errors: [] } },
];

function response(n, body, status = { prod: 200, fork: 200 }, headers = []) {
  return { root_lsn: 10 + n, route: 'POST /orders/{id}', turn_prod: `main:${10 + n}`, turn_fork: `p-1:r${10 + n}.1`, status, headers, body };
}
// 199 responses whose price changes, at another list index and value each,
// and one at index 57 that fails: two groups, the second of one response.
const responses = Array.from({ length: 199 }, (_, n) => response(n, [{ op: 'replace', path: `/items/${n % 7}/price`, prod: n, fork: n + 1 }]));
responses.splice(57, 0, response(199, [{ op: 'replace', path: '', prod: { ok: true }, fork: 'failed' }], { prod: 200, fork: 500 },
  [{ name: 'content-type', prod: ['application/json'], fork: ['text/plain'] }]));
const charge = (n) => ({ change: 'changed', kind: 'http.fetch', method: 'POST', host: 'pay.example', route: '/charge', grounding: 'approximate', turn_prod: `main:${10 + n}`, turn_fork: `p-1:r${10 + n}.1`, fields: [{ field: 'body', prod: 'a', fork: 'b' }] });
const counter = (n) => ({ actor: `counter/k${n}`, keys: [{ key: 'n', op: 'set', prod: String(n), fork: String(n + 1) }], sql: [] });
const notes = { actor: 'notes/a', keys: [], sql: [1, 2].map((pk) => ({ table: 'notes', op: 'insert', pk: [pk], prod: null, fork: { id: pk } })) };
const band = { p50: 1, p95: 1, p99: 1 };
const diff = {
  summary: { root_inputs: 205, changed: true }, base: null, code: null, options: null, kinds: [], grounding: [], causes: [],
  responses: { changed: 250, unchanged: 5, items: responses },
  effects: { added: 1, removed: 0, changed: 2, items: [charge(1), charge(2), { change: 'added', kind: 'http.fetch', method: 'GET', host: 'audit.example', route: '/log', grounding: 'live', turn_prod: null, turn_fork: 'p-1:r3.1', fields: [] }] },
  state: { isolated: Array.from({ length: 60 }, (_, n) => ({ root_lsn: 10 + n, ...counter(n % 6) })), continuous: [...Array.from({ length: 6 }, (_, n) => counter(n)), notes] },
  cumulative: { actors_changed: 8, items: Array.from({ length: 6 }, (_, n) => counter(n)) },
  errors: { introduced: 0, fixed: 0, new_orphans: 0, outcome_unknown: 0, items: [] },
  resources: { fuel: { prod: band, fork: band }, memory: { prod: band, fork: band }, fuel_p99_change: 0, memory_p99_change: 0 },
  samples: {},
};

// What the page shows, read in the page.
const READ_LIST = `[...document.querySelectorAll('#view-content tbody tr')].map((row) => row.cells[4].textContent)`;
const READ_POLICY = `(() => {
  const dd = [...document.querySelectorAll('#proposal-detail dt')].find((dt) => dt.textContent === 'policy').nextElementSibling;
  return { first: dd.firstChild.firstChild.textContent, rules: [...dd.querySelectorAll('li')].map((li) => li.textContent) };
})()`;

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, '')) return;
    const url = new URL(req.url, 'http://127.0.0.1');
    const body = url.pathname === '/v1/auth/session' ? { authenticated: true, oidc_enabled: false, scopes: ['read'], principal: 'fixture-reviewer', csrf_token: null, expires_at_ms: null }
      : url.pathname === '/v1/proposals' ? { proposals }
        : url.pathname === '/v1/proposals/p-1' ? proposal
          : url.pathname === '/v1/proposals/p-1/diff' ? diff : null;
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
  async function loaded(detail) {
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      if (await evaluate(`document.getElementById('status')?.textContent === 'Proposals loaded.' && !!document.getElementById('proposal-detail') === ${detail}`)) return;
    }
    throw new Error(`timeout: ${await evaluate(`document.getElementById('status')?.textContent + ' ' + document.getElementById('error')?.textContent`)}`);
  }
  try {
    await width(1280);
    await loaded(false);
    assert.deepEqual(await evaluate(READ_LIST), ['Deny: no-new-errors, broken-rule, pii-masked-needs-approval', '—', 'Allow']);

    await evaluate(`location.hash = '#proposals/p-1'`);
    await loaded(true);
    assert.deepEqual(await evaluate(READ_POLICY), { first: 'Deny', rules: [
      'no-new-errors → Deny', 'broken-rule → Approval required',
      'pii-masked-needs-approval → Approval required: 3 turns could not be verified without personal data',
      'broken-rule could not be evaluated, which counts as firing: no such key: foo'] });
    await width(375);
    await sleep(100);
    assert.ok(await evaluate(`document.documentElement.scrollWidth <= innerWidth`), 'horizontal overflow at 375 px');
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ }
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok proposal-view');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
