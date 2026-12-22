#!/usr/bin/env node
'use strict';
/*
 * Admin UI paging at the end of a list (issue 1362). The fixture pages as
 * the daemon does: `next` only when another row follows the page. A list of
 * exactly one or two pages of 50 offers no further page; 51 dead letters
 * page to the last one. A continuation that comes back empty anyway (the
 * list changed between pages) keeps the rows on screen, drops the control
 * and says no further entries. History announces this in the status
 * line too, while a page with turns announces its count (issue 1810).
 * Next actors and First actors page the kind the last Filter submitted,
 * not an edit of the field since (issue 1724).
 * Run: node scripts/test-ui-paging-end.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi, accessible } = require('./test-ui-common.cjs');

const PAGE = 50;
// `actors` counts the `counter` actors, `audits` the `audit` ones, which sort before them.
const counts = { dead: 50, actors: 50, audits: 0, turns: 50 };
// Set: every continuation page is empty, as if its rows went away.
let vanish = false;
const pad = (n) => String(n).padStart(3, '0');
const deadId = (i) => `main:${i + 1}`;
let deadReads = 0;
const actorReads = [];
const missingActor = `counter/${'a'.repeat(256)}`;

function page(total, start, limit, row, cursor) {
  const rows = [];
  for (let i = start; i < Math.min(total, start + limit); i += 1) rows.push(row(i));
  const more = start + rows.length < total;
  return { rows, next: more && rows.length ? cursor(start + rows.length - 1) : null };
}

function answer(url) {
  const limit = Number(url.searchParams.get('limit') || 100);
  const after = url.searchParams.get('after');
  const before = url.searchParams.get('before');
  if (url.pathname === '/v1/dead-letters') {
    deadReads += 1;
    const from = url.searchParams.get('from');
    const start = from ? Math.max(0, Number(from.split(':')[1]) - 1) : after ? Number(after.split(':')[1]) : 0;
    const p = vanish && after ? { rows: [], next: null } : page(counts.dead, start, limit, (i) => ({
      id: deadId(i), actor: `counter/a${pad(i)}`, input: { type: 'message', summary: `n${i}` },
      error_code: i === PAGE ? 'EFFECT_OUTCOME_UNKNOWN' : 'TURN_FAILED', message: 'failed', resent_as: null,
    }), deadId);
    return { dead_letters: p.rows, next: p.next };
  }
  if (url.pathname === '/v1/actors') {
    // The kind asked for, in kind/key order after the exclusive kind/key
    // cursor: a kind that sorts before the cursor's has no rows after it.
    const kind = url.searchParams.get('kind');
    const [afterKind, afterKey] = after ? after.split('/') : ['', ''];
    const rows = [['audit', counts.audits], ['counter', counts.actors]].flatMap(([k, n]) => Array.from({ length: n }, (_, i) => ({
      kind: k, key: `a${pad(i)}`, schema_version: 1, turns: counts.turns, last_turn_id: `main:${i}`, sql: false,
    }))).filter((a) => (!kind || a.kind === kind) && (a.kind > afterKind || (a.kind === afterKind && a.key > afterKey)));
    const p = vanish && after ? { rows: [], next: null } : page(rows.length, 0, limit, (i) => rows[i], (i) => `${rows[i].kind}/${rows[i].key}`);
    return { actors: p.rows, next: p.next };
  }
  if (url.pathname.endsWith('/history')) {
    const lsn = (i) => counts.turns - i;
    const start = before ? counts.turns - Number(before) + 1 : 0;
    const p = vanish && before ? { rows: [], next: null } : page(counts.turns, start, limit, (i) => ({
      turn_id: `main:${lsn(i)}`, lsn: lsn(i), logical_time_ms: lsn(i), input: { type: 'message', summary: 'hi' },
      outcome: 'committed', writes: [], sql_changes: 0, fuel_used: 1, effects: [],
    }), lsn);
    return { turns: p.rows, next: p.next };
  }
  return null;
}

const READ = (section) => `(() => {
  const node = document.getElementById(${JSON.stringify(section)});
  if (!node) return null;
  return {
    heading: node.querySelector('h2')?.textContent,
    rows: [...node.querySelectorAll('tbody tr')].map((tr) => tr.firstChild.textContent),
    buttons: [...node.querySelectorAll('button[id]')].map((b) => b.id),
    text: node.textContent,
    status: document.getElementById('status').textContent,
    error: document.getElementById('error').textContent,
  };
})()`;

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, '')) return;
    const url = new URL(req.url, 'http://127.0.0.1');
    const reply = (code, body) => {
      res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === '/v1/auth/session') {
      return reply(200, { authenticated: true, oidc_enabled: false, scopes: ['read'], principal: 'fixture-reader', csrf_token: null, expires_at_ms: null });
    }
    if (url.pathname.startsWith('/v1/actors')) actorReads.push(url.pathname);
    if (url.pathname === `/v1/actors/${missingActor}/history`) {
      return reply(404, { error: { code: 'ACTOR_NOT_FOUND', message: `actor ${missingActor} has no turns` } });
    }
    const body = answer(url);
    if (body) return reply(200, body);
    reply(404, { error: { code: 'NOT_FOUND', message: url.pathname } });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#deadletters`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  async function shown(section, ready, detail) {
    let last = null;
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      last = await evaluate(READ(section));
      if (last && ready(last)) return last;
    }
    throw new Error(`timeout: ${detail}: ${JSON.stringify(last && { ...last, text: last.text.slice(0, 200) })}`);
  }
  // Focuses a control and activates it, as a keyboard user would.
  const click = (id) => evaluate(`(() => { const b = document.getElementById(${JSON.stringify(id)}); b.focus(); b.click(); })()`);
  async function open(view, section, title) {
    await evaluate(`location.hash === '#${view}' ? document.getElementById('refresh-button').click() : (location.hash = '#${view}')`);
    return shown(section, (v) => v.status === `${title} loaded.` && v.rows.length > 0, `open ${view}`);
  }
  async function selected(id) {
    await shown('deadletter-detail', (v) => v.heading === `Dead letter ${id}`, `selected ${id}`);
    assert.equal(await evaluate('document.title'), `Kronik · Dead letters · ${id}`);
    assert.equal(await evaluate('location.hash'), `#deadletters/${encodeURIComponent(id)}`);
  }
  const emptyList = (v) => /: no entries\./.test(v.text);
  async function lookup(actor) {
    await evaluate(`document.getElementById('actor-kind').select()`);
    await page.send('Input.insertText', { text: actor });
    const enter = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 };
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', ...enter, text: '\r' });
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', ...enter });
  }
  try {
    let v = await shown('deadletter-list', (x) => x.status === 'Dead letters loaded.' && x.rows.length > 0, 'dead letters');
    assert.equal(v.rows.length, 50);
    assert.deepEqual(v.buttons, [], 'a full last page offers another');

    counts.dead = 51;
    v = await open('deadletters', 'deadletter-list', 'Dead letters');
    assert.deepEqual(v.buttons, ['deadletters-next']);
    await click('deadletters-next');
    v = await shown('deadletter-list', (x) => x.buttons.includes('deadletters-first'), 'dead letters page 2');
    assert.deepEqual(v.rows, ['main:51']);
    assert.deepEqual(v.buttons, ['deadletters-first']);

    counts.dead = 100;
    v = await open('deadletters', 'deadletter-list', 'Dead letters');
    await click('deadletters-next');
    v = await shown('deadletter-list', (x) => x.buttons.includes('deadletters-first'), 'dead letters page 2 of 2');
    assert.equal(v.rows.length, 50);
    assert.equal(v.rows[0], 'main:51');
    assert.deepEqual(v.buttons, ['deadletters-first']);

    assert.equal(await evaluate('document.title'), 'Kronik · Dead letters');
    await evaluate(`document.querySelector('[data-testid="deadletter-open"]').click()`);
    await selected('main:51');
    const resendDescription = () => evaluate(`document.getElementById('resend-button').ariaDescribedByElements.map((node) => node.innerText).join(' ')`);
    assert.match(await resendDescription(), /Check the target system before resending.*Resend only if you confirm it did not happen/);
    await evaluate(`document.querySelectorAll('[data-testid="deadletter-open"]')[1].click()`);
    await selected('main:52');
    assert.match(await resendDescription(), /A real resend may perform production effects/);
    assert.doesNotMatch(await resendDescription(), /Check the target system/);
    await evaluate('history.back()');
    await selected('main:51');
    await evaluate('history.forward()');
    await selected('main:52');

    counts.dead = 52;
    deadReads = 0;
    await evaluate('location.reload()');
    v = await shown('deadletter-list', (x) => deadReads > 0 && x.status === 'Dead letters loaded.' && x.rows[0] === 'main:52', 'reloaded selection');
    assert.deepEqual(v.rows, ['main:52']);
    await selected('main:52');
    assert.equal(deadReads, 1);
    assert.equal(await evaluate('document.activeElement.id'), 'deadletter-detail');
    assert.deepEqual(await accessible(page.send, `document.getElementById('deadletter-detail')`), { role: 'region', name: 'Dead letter main:52' });

    counts.dead = 10050;
    deadReads = 0;
    await evaluate(`location.hash = '#deadletters/main%3A10000'`);
    await selected('main:10000');
    assert.equal(deadReads, 1);
    v = await evaluate(READ('deadletter-list'));
    assert.equal(v.rows[0], 'main:10000');
    assert.equal(v.rows.at(-1), 'main:10049');
    await click('deadletters-next');
    await shown('deadletter-list', (x) => x.rows[0] === 'main:10050', 'page after selection');
    await click('deadletters-first');
    await shown('deadletter-list', (x) => x.rows[0] === 'main:1', 'first page after selection');

    deadReads = 0;
    await evaluate(`location.hash = '#deadletters/main%3A10051'`);
    v = await shown('deadletter-detail', (x) => x.text.includes('main:10051 not found'), 'missing dead letter');
    assert.equal(deadReads, 2);
    assert.match(v.text, /Next dead letters/);
    assert.equal(await evaluate('document.title'), 'Kronik · Dead letters');
    assert.equal(await evaluate('document.activeElement.id'), 'deadletter-detail');
    await click('deadletters-next');
    await shown('deadletter-list', (x) => x.rows[0] === 'main:51', 'paging after a missing link');

    deadReads = 0;
    await evaluate(`location.hash = '#deadletters/main%3A0'`);
    await shown('deadletter-detail', (x) => x.text.includes('main:0 not found'), 'missing id before a real row');
    assert.equal(deadReads, 2);
    assert.equal(await evaluate(`document.getElementById('resend-form')`), null);
    counts.dead = 52;

    // An empty continuation keeps the rows and does not read as an empty queue.
    vanish = true;
    v = await open('deadletters', 'deadletter-list', 'Dead letters');
    await click('deadletters-next');
    v = await shown('deadletter-list', (x) => x.text.includes('no further entries'), 'dead letters empty continuation');
    assert.equal(v.rows.length, 50);
    assert.equal(v.rows[0], 'main:1');
    assert.deepEqual(v.buttons, []);
    assert.equal(emptyList(v), false, v.text);
    assert.equal(await evaluate(`document.activeElement.id`), 'deadletter-list', 'focus left the list');
    assert.equal(v.status, 'No further dead letters.');
    vanish = false;

    v = await open('history', 'actors', 'History');
    assert.equal(v.rows.length, 50);
    assert.deepEqual(v.buttons, [], 'a full last actor page offers another');
    await evaluate(`document.querySelector('[data-testid="actor-open"]').click()`);
    v = await shown('actor-history', (x) => x.status === 'Loaded 50 turns.', 'actor history');
    assert.equal(v.rows.length, 50);
    assert.deepEqual(v.buttons, [], 'a full last history page offers another');

    counts.turns = PAGE + 2;
    await open('history', 'actors', 'History');
    await evaluate(`document.querySelector('[data-testid="actor-open"]').click()`);
    await shown('actor-history', (x) => x.buttons.includes('history-next'), 'actor history page 1');
    await click('history-next');
    v = await shown('actor-history', (x) => x.buttons.includes('history-newest'), 'actor history page 2');
    assert.deepEqual(v.rows, ['main:2', 'main:1']);
    assert.equal(v.status, 'Loaded 2 turns.');

    counts.actors = 51;
    counts.turns = 51;
    vanish = true;
    v = await open('history', 'actors', 'History');
    await click('actors-next');
    v = await shown('actors', (x) => x.text.includes('no further entries'), 'actors empty continuation');
    assert.equal(v.rows.length, 50);
    assert.deepEqual(v.buttons, []);
    assert.equal(emptyList(v), false, v.text);
    assert.equal(v.status, 'No further actors.');
    await evaluate(`document.querySelector('[data-testid="actor-open"]').click()`);
    v = await shown('actor-history', (x) => x.buttons.includes('history-next'), 'actor history page 1');
    const firstPage = v.rows;
    await click('history-next');
    v = await shown('actor-history', (x) => x.text.includes('no further entries'), 'history empty continuation');
    assert.equal(v.rows.length, PAGE);
    assert.deepEqual(v.rows, firstPage);
    assert.deepEqual(v.buttons, []);
    assert.equal(emptyList(v), false, v.text);
    assert.equal(v.status, 'No further turns.');
    assert.equal(await evaluate(`document.activeElement.id`), 'actor-history', 'focus left the history');
    assert.equal(v.error, '');

    // Next and First page the kind the last Filter submitted. The field is
    // edited to `audit` and not submitted: with counter's cursor that kind
    // matches nothing and would leave counter's rows under "no further entries".
    vanish = false;
    counts.audits = 1;
    await open('history', 'actors', 'History');
    await evaluate(`document.getElementById('actor-kind').value = 'counter'; document.getElementById('actor-filter').requestSubmit()`);
    await shown('actors', (x) => x.rows[0] === 'counter/a000' && x.buttons.includes('actors-next'), 'counter filter');
    await evaluate(`document.querySelector('[data-testid="actor-open"]').click()`);
    await shown('actor-history', (x) => x.text.startsWith('Actor history: counter/a000') && x.buttons.includes('history-next'), 'counter/a000 history');
    await evaluate(`document.getElementById('actor-kind').value = 'audit'`);
    await click('actors-next');
    v = await shown('actors', (x) => x.buttons.includes('actors-first') || x.text.includes('no further entries'), 'Next with an unsubmitted kind');
    assert.deepEqual(v.rows, ['counter/a050'], 'Next did not page the filtered kind');
    assert.deepEqual(v.buttons, ['actors-first']);
    await click('actors-first');
    v = await shown('actors', (x) => !x.buttons.includes('actors-first'), 'First with an unsubmitted kind');
    assert.equal(v.rows[0], 'counter/a000', 'First did not return to the filtered kind');
    assert.equal(v.rows.length, 50);
    assert.deepEqual(v.buttons, ['actors-next']);
    vanish = true;
    await click('actors-next');
    v = await shown('actors', (x) => x.text.includes('no further entries'), 'empty continuation of the filtered kind');
    assert.equal(v.rows.length, 50);
    assert.equal(v.rows[0], 'counter/a000');
    assert.deepEqual(v.buttons, []);
    vanish = false;
    await evaluate(`document.getElementById('actor-filter').requestSubmit()`);
    v = await shown('actors', (x) => x.rows[0] === 'audit/a000', 'audit filter');
    assert.deepEqual(v.rows, ['audit/a000']);
    assert.equal(v.status, 'Loaded 1 actors.');
    assert.equal((await evaluate(READ('actor-history'))).text, 'Actor historySelect an actor to read its turns.');
    assert.equal(v.error, '');

    counts.actors = 201;
    counts.turns = 2;
    v = await open('history', 'actors', 'History');
    assert.ok(v.buttons.includes('actors-next') && !v.rows.includes('counter/a200'));
    for (const [key, segment] of [['a200', 'a200'], ['.', '%2F.'], ['..', '%2F..'], ['a/b', 'a%2Fb'], ['%2F.', '%252F.']]) {
      const start = actorReads.length;
      await lookup(`counter/${key}`);
      const name = `Actor history: counter/${key}`;
      v = await shown('actor-history', (x) => x.heading === name && x.rows.length > 0, name);
      assert.deepEqual(actorReads.slice(start), [`/v1/actors/counter/${segment}/history`]);
      assert.deepEqual(v.rows, ['main:2', 'main:1']);
      assert.deepEqual(await accessible(page.send, 'document.activeElement'), { role: 'region', name });
      assert.equal(await evaluate('location.href'), `${origin}/ui/#history`);
      assert.equal(await evaluate('localStorage.length + sessionStorage.length'), 0);
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 320, height: 640, deviceScaleFactor: 1, mobile: false });
    await lookup(missingActor);
    v = await shown('actor-history', (x) => x.error.includes('ACTOR_NOT_FOUND'), 'unknown actor');
    assert.ok(v.error.includes(missingActor));
    assert.equal(await evaluate('document.activeElement.id'), 'error');
    assert.deepEqual(v.rows, []);
    assert.doesNotMatch(v.text, /counter\/%2F\./);
    assert.ok(v.text.includes(missingActor));
    assert.deepEqual(v.buttons, ['history-retry']);
    assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), 'failed history load overflows at 320 CSS px');
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok paging-end');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
