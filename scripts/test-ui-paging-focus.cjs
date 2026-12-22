#!/usr/bin/env node
'use strict';
/*
 * Admin UI keyboard focus for actor and dead-letter paging (issue 251).
 * Next and First must leave focus on that section, not the document.
 * Opening a view still focuses the heading. Choosing a row still focuses
 * its detail. A dry run of approve, promote or resend submitted with
 * Enter leaves focus on its button, and a second Enter acts on the form
 * (issue 1182). A real one leaves its form done, with focus on the
 * result, and a further Enter sends nothing (issue 1721).
 * Run: node scripts/test-ui-paging-focus.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi, axeViolations, accessible } = require('./test-ui-common.cjs');

function actor(n) {
  return { kind: 'counter', key: 'a' + n, schema_version: 1, turns: 1, last_turn_id: 't' + n, sql: false };
}
function letter(n) {
  return {
    id: 'dl' + n,
    actor: 'counter/a' + n,
    input: { type: 'message', summary: 'n' + n },
    error_code: 'FAILED',
    message: 'failed',
    resent_as: null,
  };
}
function history() {
  return {
    status: 200,
    body: {
      turns: [{
        turn_id: 't0', lsn: 1, logical_time_ms: 1, input: { type: 'message', summary: 'hi' },
        outcome: 'ok', writes: [], sql_changes: 0, fuel_used: 1, effects: [],
      }],
      next: null,
    },
  };
}
function actors(after) {
  const page2 = after === 'page-2';
  return { status: 200, body: { actors: page2 ? [actor(2)] : [actor(0), actor(1)], next: page2 ? null : 'page-2' } };
}
function letters(after) {
  const page2 = after === 'dl49';
  const rows = page2 ? [letter(50)] : Array.from({ length: 50 }, (_, n) => letter(n));
  return { status: 200, body: { dead_letters: rows, next: page2 ? null : 'dl49' } };
}
const proposal = {
  id: 'p-1', status: 'evaluated', fork: 'f-1', fork_lsn: 1, verified_through_lsn: 1, diff_hash: 'abc',
  kinds: [], unchanged: [], policy: { outcome: 'require_approval', fired: [], errors: [] }, approvals: [], approval_requests: [],
};
const band = { p50: 0, p95: 0, p99: 0 };
const diff = {
  summary: {}, base: null, code: null, options: null, grounding: [], causes: [], samples: {},
  responses: { changed: 0, unchanged: 0, items: [] }, effects: { added: 0, removed: 0, changed: 0, items: [] },
  state: { isolated: [], continuous: [] }, cumulative: { actors_changed: 0, items: [] },
  errors: { introduced: 0, fixed: 0, new_orphans: 0, outcome_unknown: 0, items: [] },
  resources: { fuel: { prod: band, fork: band }, memory: { prod: band, fork: band }, fuel_p99_change: 0, memory_p99_change: 0 },
};

function driver() {
  return `'use strict';
const status = () => document.getElementById('status').textContent;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(fn, detail) {
  const start = performance.now();
  for (;;) {
    if (fn()) return;
    if (performance.now() - start > 8000) {
      const active = document.activeElement;
      throw new Error('timeout: ' + detail + ' status=' + status() + ' active=' + (active && (active.id || active.tagName)) + ' error=' + document.getElementById('error').textContent);
    }
    await sleep(20);
  }
}
// Submits the mutation form name with Enter, as a dry run or a real change,
// and waits for its result. The first submit focuses the button; a second
// presses Enter wherever the first left focus. A dry run leaves focus on
// its button. A real change leaves its form done: the button disabled and
// focus on the result's heading, where another Enter sends nothing (issue
// 1721).
async function submit(name, label, dryRun, first) {
  const dry = document.getElementById(name + '-dry-run');
  const button = document.getElementById(name + '-button');
  if (first) document.getElementById(name + '-reason').value = 'focus check';
  if (dry.checked !== dryRun) {
    dry.checked = dryRun;
    dry.dispatchEvent(new Event('change'));
  }
  await activate(first ? { id: name + '-button' } : {});
  const heading = dryRun ? 'Dry run result — nothing changed' : label + ' result';
  const result = () => document.querySelector('#' + name + '-result h3');
  const shown = () => result()?.textContent === heading;
  if (!dryRun) {
    await waitFor(() => shown() && document.activeElement === result(), name + ' result focus');
    if (!button.disabled) throw new Error('a real ' + name + ' left its button enabled');
    if (document.activeElement.getAttribute('tabindex') !== '-1') throw new Error(name + ' result heading tabindex');
    await activate({});
    await sleep(300);
    const active = document.activeElement;
    if (status() !== label + ' completed.' || active !== result() || !button.disabled || !document.getElementById('error').hidden) {
      throw new Error('Enter after a real ' + name + ' acted status=' + status() + ' active=' + (active && (active.id || active.tagName)));
    }
    return;
  }
  // The button is enabled again in the handler's last step, so the focus
  // is final once it is.
  await waitFor(() => shown() && !button.disabled, name + ' dry run result');
  const active = document.activeElement;
  if (active !== button) throw new Error(name + ' dry run dropped focus active=' + (active && (active.id || active.tagName)));
}
function assertFocus(id, detail) {
  const node = document.getElementById(id);
  const active = document.activeElement;
  if (!node || active !== node || node.getAttribute('tabindex') !== '-1') {
    throw new Error(detail + ' active=' + (active && (active.id || active.tagName)) + ' tabindex=' + (node && node.getAttribute('tabindex')));
  }
}
function watchBusy(id) {
  const node = document.getElementById(id);
  const records = [];
  const observer = new MutationObserver((list) => records.push(...list));
  observer.observe(node, { attributeFilter: ['aria-busy'], attributeOldValue: true });
  return () => {
    records.push(...observer.takeRecords());
    observer.disconnect();
    return records.slice(1).map((record) => record.oldValue).concat(node.getAttribute('aria-busy'));
  };
}
function assertLoaded(busy, message, detail) {
  const values = busy();
  if (JSON.stringify(values) !== '["true","false"]' || status() !== message) {
    throw new Error(detail + ' aria-busy=' + JSON.stringify(values) + ' status=' + status());
  }
}
async function inspect(path) {
  const reply = await fetch(path);
  if (!reply.ok) throw new Error(path + ' failed ' + reply.status + ' ' + await reply.text());
  return reply.json();
}
async function assertRegion(id, name, detail) {
  assertFocus(id, detail);
  const focused = await inspect('/focused');
  if (focused.role !== 'region' || focused.name !== name) {
    throw new Error('focused ' + id + ' is ' + focused.role + ' ' + JSON.stringify(focused.name) + ', not region ' + JSON.stringify(name));
  }
  const violations = await inspect('/axe');
  if (violations.length) throw new Error('WCAG violations with focus on ' + id + ': ' + violations.join(', '));
}
async function activate(body) {
  const reply = await fetch('/activate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!reply.ok) throw new Error('activate failed ' + reply.status + ' ' + await reply.text());
}
async function finish(ok, detail) {
  await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ok, detail }) });
}
async function run() {
  await waitFor(() => status().includes('History loaded.'), 'history');
  await activate({ id: 'nav-deadletters' });
  await waitFor(() => status().includes('Dead letters loaded.'), 'dead letters');
  assertFocus('view-title', 'opening dead letters stole focus');
  if (!document.getElementById('deadletters-next')) throw new Error('next dead letters missing');
  let busy = watchBusy('deadletter-list');
  await activate({ id: 'deadletters-next' });
  await waitFor(() => document.getElementById('deadletters-first') && document.getElementById('view-content').textContent.includes('dl50'), 'dead letter page 2');
  await assertRegion('deadletter-list', 'Dead letters', 'next dead letters dropped focus');
  assertLoaded(busy, 'Loaded 1 dead letters.', 'next dead letters');
  busy = watchBusy('deadletter-list');
  await activate({ id: 'deadletters-first' });
  await waitFor(() => document.getElementById('deadletters-next') && !document.getElementById('deadletters-first'), 'dead letter page 1');
  await assertRegion('deadletter-list', 'Dead letters', 'first dead letters dropped focus');
  assertLoaded(busy, 'Loaded 50 dead letters.', 'first dead letters');
  await activate({ testid: 'deadletter-open' });
  await waitFor(() => document.getElementById('deadletter-detail').textContent.includes('Dead letter dl0'), 'dead letter detail');
  await assertRegion('deadletter-detail', 'Dead letter dl0', 'choosing a dead letter did not move focus');
  await activate({ id: 'nav-history' });
  await waitFor(() => status().includes('History loaded.'), 'history again');
  assertFocus('view-title', 'opening history stole focus');
  if (!document.getElementById('actors-next')) throw new Error('next actors missing');
  busy = watchBusy('actors');
  await activate({ id: 'actors-next' });
  await waitFor(() => document.getElementById('actors-first') && document.getElementById('view-content').textContent.includes('counter/a2'), 'actor page 2');
  await assertRegion('actors', 'Actors', 'next actors dropped focus');
  assertLoaded(busy, 'Loaded 1 actors.', 'next actors');
  busy = watchBusy('actors');
  await activate({ id: 'actors-first' });
  await waitFor(() => document.getElementById('actors-next') && !document.getElementById('actors-first'), 'actor page 1');
  await assertRegion('actors', 'Actors', 'first actors dropped focus');
  assertLoaded(busy, 'Loaded 2 actors.', 'first actors');
  await activate({ testid: 'actor-open' });
  await waitFor(() => status().includes('Loaded 1 turns.'), 'actor history');
  await assertRegion('actor-history', 'Actor history: counter/a0', 'choosing an actor did not move focus');
  await activate({ id: 'nav-proposals' });
  await waitFor(() => status() === 'Proposals loaded.', 'proposals');
  await activate({ testid: 'proposal-open' });
  await waitFor(() => status() === 'Proposals loaded.' && document.getElementById('promote-button'), 'proposal p-1');
  await submit('approve', 'Approve proposal', true, true);
  await submit('approve', 'Approve proposal', false, false);
  await submit('promote', 'Promote proposal', true, true);
  await submit('promote', 'Promote proposal', false, false);
  await activate({ id: 'nav-deadletters' });
  await waitFor(() => status() === 'Dead letters loaded.', 'dead letters for resend');
  await activate({ testid: 'deadletter-open' });
  await waitFor(() => document.getElementById('resend-button'), 'resend form');
  await submit('resend', 'Resend dead letter', true, true);
  await submit('resend', 'Resend dead letter', false, false);
}
run().then(() => finish(true, 'ok')).catch((error) => finish(false, String(error && error.message || error)));
`;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
async function activate(send, body) {
  if (body.testid || body.id) await focusOn(send, body);
  const enter = {
    key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13,
    text: '\r', unmodifiedText: '\r',
  };
  await send('Input.dispatchKeyEvent', { type: 'keyDown', ...enter });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
}
async function focusOn(send, body) {
  const selector = body.testid ? `[data-testid="${body.testid}"]` : `#${body.id}`;
  const expression = `(() => {
    const node = document.querySelector(${JSON.stringify(selector)});
    if (!node) return 'missing';
    node.focus();
    return document.activeElement === node ? 'focused' : 'unfocused';
  })()`;
  const evaluated = await send('Runtime.evaluate', { expression, returnByValue: true });
  if (evaluated.exceptionDetails) throw new Error('focus failed ' + JSON.stringify(evaluated.exceptionDetails));
  if (!evaluated.result || evaluated.result.value !== 'focused') throw new Error('focus ' + (evaluated.result && evaluated.result.value) + ' ' + selector);
}

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const seen = [];
  let resultDone = null;
  const result = new Promise((resolve) => { resultDone = resolve; });
  let sendReady = null;
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const json = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    if (serveUi(req, res, driver())) return;
    if (req.method === 'POST' && url.pathname === '/result') {
      readBody(req).then((raw) => {
        res.writeHead(204);
        res.end();
        resultDone(JSON.parse(raw || '{}'));
      }).catch((error) => {
        res.writeHead(400);
        res.end();
        resultDone({ ok: false, detail: String(error) });
      });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/activate') {
      readBody(req).then(async (raw) => {
        try {
          await activate(await sendReady, JSON.parse(raw || '{}'));
          res.writeHead(204);
          res.end();
        } catch (error) {
          res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
          res.end(String(error && error.message || error));
        }
      }).catch((error) => {
        res.writeHead(400);
        res.end(String(error));
      });
      return;
    }
    const inspections = { '/focused': (send) => accessible(send, 'document.activeElement'), '/axe': axeViolations };
    if (req.method === 'GET' && Object.hasOwn(inspections, url.pathname)) {
      sendReady.then(inspections[url.pathname]).then((value) => json(200, value), (error) => {
        res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
        res.end(String(error && error.message || error));
      });
      return;
    }
    if (!url.pathname.startsWith('/v1/')) {
      res.writeHead(404);
      res.end();
      return;
    }
    seen.push(req.method + ' ' + url.pathname + url.search);
    if (req.method === 'GET' && url.pathname === '/v1/auth/session') {
      json(200, { authenticated: true, oidc_enabled: false, scopes: ['read', 'approve', 'promote', 'operate'], principal: 'fixture-operator', csrf_token: 'fixture-csrf', expires_at_ms: null });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/actors') {
      const reply = actors(url.searchParams.get('after'));
      json(reply.status, reply.body);
      return;
    }
    if (req.method === 'GET' && url.pathname.endsWith('/history')) {
      const reply = history();
      json(reply.status, reply.body);
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/dead-letters') {
      const reply = letters(url.searchParams.get('after'));
      json(reply.status, reply.body);
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/proposals') {
      json(200, { proposals: [proposal] });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/proposals/p-1') {
      json(200, proposal);
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/proposals/p-1/diff') {
      json(200, diff);
      return;
    }
    if (req.method === 'POST' && /^\/v1\/(proposals\/p-1\/(approve|promote)|dead-letters\/dl0\/resend)$/.test(url.pathname)) {
      const index = seen.length - 1;
      readBody(req).then((raw) => {
        const dryRun = JSON.parse(raw).dry_run;
        seen[index] += dryRun ? ' dry run' : ' real';
        const receipt = { dry_run: dryRun };
        if (url.pathname.endsWith('/approve')) receipt.approval = { proposal_id: proposal.id, diff_hash: proposal.diff_hash, verified_through_lsn: proposal.verified_through_lsn, lsn: dryRun ? 0 : 2 };
        if (url.pathname.endsWith('/promote')) receipt.deployment = { epoch: 2, lsn: dryRun ? 0 : 3 };
        if (url.pathname.endsWith('/resend') && !dryRun) {
          receipt.turn_id = 'main:1:4';
          receipt.outcome = { kind: 'failed', error_code: 'TURN_FAILED', message: 'failed again' };
        }
        json(200, receipt);
      });
      return;
    }
    json(404, { error: { code: 'NOT_FOUND', message: url.pathname } });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/`), { stdio: ['ignore', 'ignore', 'pipe'], detached: true });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  sendReady = connect(profile).then(async (page) => {
    await page.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    return page.send;
  });
  let timer;
  const timed = new Promise((resolve) => { timer = setTimeout(() => resolve({ ok: false, detail: 'chrome timeout' }), 45000); });
  const outcome = await Promise.race([result, timed]);
  clearTimeout(timer);
  try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  fs.rmSync(profile, { recursive: true, force: true });
  server.close();
  // One dry run, then one real change from a second Enter, for each form;
  // the Enter after the real change sends nothing.
  const posts = seen.filter((line) => line.startsWith('POST'));
  const expected = ['/v1/proposals/p-1/approve', '/v1/proposals/p-1/promote', '/v1/dead-letters/dl0/resend'].flatMap((url) => [`POST ${url} dry run`, `POST ${url} real`]);
  if (outcome.ok && JSON.stringify(posts) !== JSON.stringify(expected)) Object.assign(outcome, { ok: false, detail: `mutations sent: ${JSON.stringify(posts)}` });
  if (!outcome.ok) {
    console.error(outcome.detail || 'failed');
    if (seen.length) console.error(seen.join('\n'));
    if (stderr) console.error(stderr.slice(-2000));
    process.exit(1);
  }
  console.log('ok paging-focus');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
