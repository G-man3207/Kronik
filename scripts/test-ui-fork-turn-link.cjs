#!/usr/bin/env node
'use strict';
/*
 * Admin UI fork turn links in a proposal diff (issue 1361). The daemon
 * answers a turn of a fork built with personal data with SCOPE_MISSING when
 * the caller lacks pii:read, and that code clears the session. Without
 * pii:read the diff shows such a fork turn id as text, sends no request for
 * it, and keeps the production turns as links that open without clearing
 * the session. With pii:read, or for a --no-pii fork, the fork turn opens
 * from the diff.
 * The stand-in models the daemon's rule: a cookie session with read and
 * approve, and a bearer `pii` with read and pii:read.
 * Run: node scripts/test-ui-fork-turn-link.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi } = require('./test-ui-common.cjs');

const band = { p50: 1, p95: 1, p99: 1 };
const proposal = (fork) => ({
  id: fork, status: 'evaluated', fork, fork_lsn: 9, verified_through_lsn: 20, diff_hash: 'b3:00', kinds: [], unchanged: [],
  policy: { outcome: 'allow', fired: [], errors: [] }, approvals: [], approval_requests: [],
});
const body = [
  { op: 'replace', path: '/enabled', prod: false, fork: 'false' },
  { op: 'replace', path: '/count', prod: 0, fork: '0' },
  { op: 'replace', path: '/name', prod: null, fork: '' },
  { op: 'replace', path: '/blank', prod: '', fork: '  ' },
  { op: 'replace', path: '/label', prod: 'a b', fork: 'a  b ' },
  { op: 'add', path: '/new', prod: null, fork: null },
  { op: 'remove', path: '/old', prod: null, fork: null },
];
const redacted = body.map(({ op, prod, fork }) => ({
  op, path: '/[redacted]', prod: prod === null ? null : '[redacted]', fork: fork === null ? null : '[redacted]',
}));
// A fork turn in every section of the diff that links one: responses,
// frames, effects, errors, causes and samples.
const diff = (fork, noPii, scopes) => {
  const pair = { turn_prod: 'main:10', turn_fork: `${fork}:r10.0` };
  return {
    schema: 'kronik.diff/v1', fork, proposal_id: fork, summary: { root_inputs: 1, changed: true }, base: null, code: null,
    options: { no_pii: noPii }, kinds: [], grounding: [],
    causes: [{ kind: 'orders', input: 'POST /orders/{id}', origins: 1, consequences: 0, root_inputs: 1, samples: [`${fork}:r10.0`] }],
    responses: { changed: 1, unchanged: 0, items: [{ root_lsn: 10, route: 'POST /orders/{id}', ...pair, status: { prod: 200, fork: 500 }, headers: [], body: scopes.includes('pii:read') ? body : redacted }] },
    frames: {
      inputs: { open: 1, frame: 0, close: 0 }, unchanged: 0, changed: 1, skipped: 0, sent: { prod: 1, fork: 1 }, send_now: { recorded: 0, modeled: 0 },
      items: [{ root_lsn: 10, input: 'connection open WEBSOCKET /chat/{key}/ws', ...pair, open: { prod: 'accept', fork: 'refuse 403' }, frames: [] }],
    },
    effects: { added: 0, removed: 0, changed: 1, items: [{ change: 'changed', kind: 'http.fetch', method: 'POST', host: 'pay.example', route: '/charge', grounding: 'exact', ...pair, fields: [{ field: 'body', prod: 'a', fork: 'b' }] }] },
    state: { isolated: [], continuous: [] }, cumulative: { actors_changed: 0, items: [] },
    errors: { introduced: 1, fixed: 0, new_orphans: 0, outcome_unknown: 0, items: [{ kind: 'introduced', error_code: 'TRAP', message: 'unreachable', input: 'POST /orders/{id}', ...pair }] },
    resources: { fuel: { prod: band, fork: band }, memory: { prod: band, fork: band }, fuel_p99_change: 0, memory_p99_change: 0 },
    samples: { origins: [`${fork}:r10.0`, 'main:10'], consequences: [], responses_changed: [`${fork}:r10.0`], effects_changed: [], errors_introduced: [], synthetic: [],
      preview: [{ turn: `${fork}:r10.0`, method: 'POST', route: '/orders/{id}', status: 500, outcome: 'error' }] },
  };
};
const forks = { 'p-1': false, 'p-2': true };
const SECTIONS = ['diff-responses', 'diff-frames', 'diff-effects', 'diff-errors', 'diff-causes', 'diff-samples'];

const turnRequests = [];

const READ_TURNS = `(() => Object.fromEntries(${JSON.stringify(SECTIONS)}.map((id) => {
  const area = document.getElementById(id);
  const links = [...new Set([...area.querySelectorAll('a[href^="#turn/"]')].map((a) => decodeURIComponent(a.getAttribute('href').slice(6))))].sort();
  const text = [...new Set([...area.querySelectorAll('span')].filter((s) => /^p-[0-9]+:/.test(s.textContent)).map((s) => s.textContent))];
  return [id, { links, text }];
})))()`;
const SIGNED_IN = `!document.getElementById('session-status').textContent.startsWith('Not signed in')`;

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, '')) return;
    const url = new URL(req.url, 'http://127.0.0.1');
    const scopes = req.headers.authorization === 'Bearer pii' ? ['read', 'pii:read'] : ['read', 'approve'];
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const [, proposalId, rest] = url.pathname.match(/^\/v1\/proposals\/([^/]+)(\/diff)?$/) || [];
    const [, turnId, trace] = url.pathname.match(/^\/v1\/turns\/([^/]+)(\/trace)?$/) || [];
    if (url.pathname === '/v1/auth/session') {
      return reply(200, { authenticated: true, oidc_enabled: false, scopes, principal: 'fixture-reviewer', csrf_token: null, expires_at_ms: null });
    }
    if (proposalId in forks) return reply(200, rest ? diff(proposalId, forks[proposalId], scopes) : proposal(proposalId));
    if (turnId) {
      const id = decodeURIComponent(turnId);
      if (!trace) turnRequests.push(id);
      // The daemon's require_fork_pii: a fork with personal data needs pii:read.
      if (forks[id.split(':')[0]] === false && !scopes.includes('pii:read')) {
        return reply(403, { error: { code: 'SCOPE_MISSING', message: 'this request needs the pii:read scope', hint: 'Use a token with pii:read.' } });
      }
      const input = { type: 'http', summary: 'POST /orders/1' };
      const outcome = { kind: 'ok' };
      return reply(200, trace
        ? { actor: 'orders/1', root: id, ancestors: [], turn: { turn_id: id, input, outcome }, descendants: [], truncated: false }
        : { turn_id: id, actor: 'orders/1', lsn: 10, input, outcome, effects: [] });
    }
    reply(404, { error: { code: 'NOT_FOUND', message: url.pathname } });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#proposals/p-1`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  async function loaded(status, heading) {
    const expected = JSON.stringify([status, heading]);
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      if (await evaluate(`JSON.stringify([document.getElementById('status')?.textContent, document.querySelector('#view-content section h2')?.textContent ?? null]) === ${JSON.stringify(expected)}`)) return;
    }
    throw new Error(`timeout waiting for ${expected}: ${await evaluate(`document.getElementById('status')?.textContent + ' | ' + document.getElementById('error')?.textContent + ' | ' + document.getElementById('session-status')?.textContent`)}`);
  }
  const titled = async (title) => assert.equal(await evaluate('document.title'), title);
  const responseCells = () => evaluate(`(() => {
    document.querySelector('#diff-responses summary').click();
    return [...document.querySelectorAll('#diff-responses [aria-label="Response body operations"] tbody tr')]
      .map((row) => [...row.cells].map((cell) => cell.innerText));
  })()`);
  const openTurn = async (id) => {
    await evaluate(`document.querySelector('#view-content a[href="#turn/${encodeURIComponent(id)}"]').click()`);
    await loaded('Turn & causal tree loaded.', `Turn ${id}`);
    await titled(`Kronik · Turn & causal tree · ${id}`);
  };
  const openProposal = async (id) => {
    await evaluate(`location.hash = '#proposals/${id}'`);
    await loaded('Proposals loaded.', `Proposal ${id}`);
    await titled(`Kronik · Proposals · ${id}`);
  };
  try {
    // read and approve, no pii:read: the fork turns are text, the
    // production turns links.
    await loaded('Proposals loaded.', 'Proposal p-1');
    await titled('Kronik · Proposals · p-1');
    const hidden = '"[redacted]"';
    assert.deepEqual(await responseCells(), [
      ['replace /[redacted]', hidden, hidden],
      ['replace /[redacted]', hidden, hidden],
      ['replace /[redacted]', 'null', hidden],
      ['replace /[redacted]', hidden, hidden],
      ['replace /[redacted]', hidden, hidden],
      ['add /[redacted]', '—', 'null'],
      ['remove /[redacted]', 'null', '—'],
    ]);
    const closed = await evaluate(READ_TURNS);
    for (const id of SECTIONS) {
      assert.deepEqual(closed[id], { links: id === 'diff-causes' ? [] : ['main:10'], text: ['p-1:r10.0'] }, id);
    }
    await openTurn('main:10');
    assert.ok(await evaluate(SIGNED_IN), 'a production turn link signed the operator out');
    assert.deepEqual(turnRequests, ['main:10'], 'no request for a fork turn the session cannot read');

    // A --no-pii fork's turns open without pii:read.
    await openProposal('p-2');
    const noPii = await evaluate(READ_TURNS);
    for (const id of SECTIONS) {
      assert.deepEqual(noPii[id], { links: id === 'diff-causes' ? ['p-2:r10.0'] : ['main:10', 'p-2:r10.0'], text: [] }, id);
    }
    await openTurn('p-2:r10.0');
    assert.ok(await evaluate(SIGNED_IN), 'a --no-pii fork turn link signed the operator out');

    // With pii:read the fork turn of a fork with personal data opens.
    await evaluate(`document.getElementById('bearer-token').value = 'pii'; document.getElementById('token-form').requestSubmit()`);
    await loaded('Turn & causal tree loaded.', 'Turn p-2:r10.0');
    assert.ok(await evaluate(`document.getElementById('session-status').textContent.startsWith('Bearer token. Scopes: read, pii:read.')`), 'signed in with the pii bearer');
    await openProposal('p-1');
    assert.deepEqual(await responseCells(), [
      ['replace /enabled', 'false', '"false"'],
      ['replace /count', '0', '"0"'],
      ['replace /name', 'null', '""'],
      ['replace /blank', '""', '"  "'],
      ['replace /label', '"a b"', '"a  b "'],
      ['add /new', '—', 'null'],
      ['remove /old', 'null', '—'],
    ]);
    const open = await evaluate(READ_TURNS);
    for (const id of SECTIONS) {
      assert.deepEqual(open[id], { links: id === 'diff-causes' ? ['p-1:r10.0'] : ['main:10', 'p-1:r10.0'], text: [] }, id);
    }
    await openTurn('p-1:r10.0');
    assert.ok(await evaluate(SIGNED_IN), 'a readable fork turn link signed the operator out');
    assert.deepEqual(turnRequests, ['main:10', 'p-2:r10.0', 'p-2:r10.0', 'p-1:r10.0']);

    await evaluate(`location.hash = '#turn'`);
    await loaded('Turn & causal tree loaded.', null);
    await titled('Kronik · Turn & causal tree');
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok fork-turn-link');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
