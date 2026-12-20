#!/usr/bin/env node
'use strict';
/**
 * Admin UI causal tree bounds (issue 2052). A trace names each bound that
 * left turns out in `truncated_by`: `descendants` when the turn caused more
 * than 1,000 turns, `turns` when the tree has more turns than a trace reads.
 * The causal tree shows one note for each, and none for a whole tree.
 * Run: node scripts/test-ui-trace-bounds.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi } = require('./test-ui-common.cjs');

const bounds = { 'main:1': [], 'main:2': ['descendants'], 'main:3': ['turns'], 'main:4': ['descendants', 'turns'] };
const NOTES = `[...document.querySelectorAll('#causal-tree .notice')].map((p) => p.textContent)`;

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, '')) return;
    const url = new URL(req.url, 'http://127.0.0.1');
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const [, turnId, trace] = url.pathname.match(/^\/v1\/turns\/([^/]+)(\/trace)?$/) || [];
    if (url.pathname === '/v1/auth/session') {
      return reply(200, { authenticated: true, oidc_enabled: false, scopes: ['read'], principal: 'fixture-reader', csrf_token: null, expires_at_ms: null });
    }
    const id = decodeURIComponent(turnId || '');
    if (!(id in bounds)) return reply(404, { error: { code: 'NOT_FOUND', message: url.pathname } });
    const input = { kind: 'timer', summary: 'tick' };
    const outcome = { kind: 'committed' };
    const by = bounds[id];
    reply(200, trace
      ? { actor: 'clock/a', root: null, ancestors: [], turn: { turn_id: id, input, outcome }, descendants: [], truncated: by.length > 0, ...(by.length ? { truncated_by: by } : {}) }
      : { turn_id: id, actor: 'clock/a', lsn: 1, input, outcome, effects: [] });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#turn/main:1`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  async function notes(id) {
    await evaluate(`location.hash = '#turn/${id}'`);
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      const loaded = await evaluate(`document.getElementById('status')?.textContent === 'Turn & causal tree loaded.'
        && document.querySelector('#view-content section h2')?.textContent === 'Turn ${id}' && !!document.getElementById('causal-tree')`);
      if (loaded) return evaluate(NOTES);
    }
    throw new Error(`timeout: ${await evaluate(`document.getElementById('status')?.textContent + ' | ' + document.getElementById('error')?.textContent`)}`);
  }
  try {
    assert.deepEqual(await notes('main:1'), []);
    const [descendants] = await notes('main:2');
    assert.match(descendants, /more than 1,000 turns: the tree shows the first 1,000\.$/);
    const [turns] = await notes('main:3');
    assert.match(turns, /more turns than a trace reads: it shows the 2,000 nearest this turn in the log and the root input/);
    assert.deepEqual(await notes('main:4'), [descendants, turns]);
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok trace-bounds');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
