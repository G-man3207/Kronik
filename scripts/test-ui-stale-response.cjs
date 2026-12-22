#!/usr/bin/env node
'use strict';
/*
 * Admin UI answers that arrive out of order (issue 1364). The fixture holds
 * chosen answers until the script releases them, so an older answer arrives
 * after a newer one:
 * - an actor filter's answer after the next filter's does not replace the
 *   list the field names;
 * - a filter clears the open actor's history, and an "Older turns" answer
 *   in flight when it was submitted does not fill the section (issue 1623);
 *   Next actors and First actors keep the open history;
 * - a dead-letter Next that was in flight when a resend reloaded the list
 *   does not replace that reload, so "Resent as" stays as the server has it;
 * - a history load, actor page or dead-letter page that fails after a newer
 *   load replaced it leaves the error, the status line and focus alone; a
 *   failure of the latest load still reports and focuses the error (issue
 *   1720);
 * - a history load in flight has its section busy and the status line
 *   says so. The failure of the latest one puts back what the section
 *   showed, with a retry of the page that failed, for an actor's first
 *   page and for an older page: never "Loading turns…". A load that
 *   succeeds ends that failure, and only that one. A load another
 *   replaced, by a load or by a filter, leaves neither its placeholder,
 *   its busy state nor its status line behind (issue 1913);
 * - a 401 (with a JSON body or without one) to a real resend sent with the
 *   previous bearer does not clear the bearer submitted since;
 * - a real resend that returns after its form was replaced, by opening that
 *   letter again or another one or by Refresh, still marks its letter
 *   resent in the view on screen: the list shows the new turn, and that
 *   letter, if open, shows it instead of Resend, while another open letter
 *   and focus outside the letter stay as they are. A reload of the list
 *   that fails after it is reported as its own failure, not the resend's; a
 *   resend that fails reports that and marks nothing; one that returns
 *   after the view was left only says that it completed (issue 1722);
 * - a real resend whose connection closes before its answer may have run:
 *   its form is not offered again, and one that outlives Refresh says it
 *   may have been sent. Both name the view that shows whether it ran, and
 *   neither says it was not sent or to try again (issue 1909).
 * Also checks the history requests Chrome sends for dot keys (issue 1723).
 * Run: node scripts/test-ui-stale-response.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi, axeViolations, accessible } = require('./test-ui-common.cjs');

// Records each response body the app has read, once read: everything the
// app does with it runs in the same task, before the next CDP evaluate.
const DRIVER = `window.__settled = [];
window.__resends = [];
const send = window.fetch;
window.fetch = (url, options) => {
  if (options?.method === 'POST' && url.endsWith('/resend') && !JSON.parse(options.body).dry_run) window.__resends.push(url);
  return send(url, options);
};
const json = Response.prototype.json;
Response.prototype.json = function () {
  const url = this.url;
  return json.call(this).finally(() => window.__settled.push(url));
};`;

// Actor key and expected history path segment. The fixture also exercises
// encoding a space, though the daemon disallows whitespace in actor keys.
const dotKeys = [
  ['.', '%2F.'], ['..', '%2F..'], ['history', 'history'],
  ['%2F.', '%252F.'], ['a+b.', 'a%2Bb.'], ['a b', 'a%20b'],
];
const LETTERS = 51;
const pad = (n) => String(n).padStart(3, '0');
const resent = new Map();
const listAuth = [];

// Held requests by "METHOD /path?query", answered when the script releases
// them: a held resend is recorded then, as the daemon records it before it
// answers, so a list loaded while it is held does not show it.
const held = new Map();
function hold(name, reply) {
  const entry = { reply };
  entry.arrived = new Promise((resolve) => { entry.arrive = resolve; });
  held.set(name, entry);
  return entry;
}

function letters(after, from) {
  const start = from ? Number(from.slice(2)) : after ? Number(after.slice(2)) + 1 : 0;
  const rows = [];
  for (let i = start; i < Math.min(LETTERS, start + 50); i += 1) {
    const id = `dl${pad(i)}`;
    rows.push({ id, actor: `counter/a${pad(i)}`, input: { type: 'message', summary: `n${i}` }, error_code: 'TURN_FAILED', message: 'failed', resent_as: resent.get(id) ?? null });
  }
  const more = start + rows.length < LETTERS;
  return { dead_letters: rows, next: more ? rows[rows.length - 1].id : null };
}

function answer(req, url, body) {
  const bearer = (req.headers.authorization || '').replace(/^Bearer /, '');
  if (url.pathname === '/v1/auth/session') {
    return { status: 200, body: { authenticated: true, oidc_enabled: false, scopes: ['read', 'operate'], principal: bearer || 'fixture-cookie', csrf_token: 'fixture-csrf', expires_at_ms: null } };
  }
  if (url.pathname === '/v1/actors') {
    const kind = url.searchParams.get('kind') || 'counter';
    if (kind === 'dots') {
      const actors = dotKeys.map(([key]) => ({ kind, key, schema_version: 1, turns: 2, last_turn_id: 'main:2', sql: false }));
      return { status: 200, body: { actors, next: null } };
    }
    const after = url.searchParams.get('after');
    const n = after ? Number(after.slice(-1)) + 1 : 1;
    return { status: 200, body: { actors: [{ kind, key: `a${n}`, schema_version: 1, turns: 2, last_turn_id: 'main:2', sql: false }], next: n < 3 ? `${kind}/a${n}` : null } };
  }
  const history = url.pathname.match(/^\/v1\/actors\/([^/]+)\/([^/]+)\/history$/);
  if (history) {
    const lsn = url.searchParams.get('before') ? 1 : 2;
    const turns = [{ turn_id: `main:${lsn}`, lsn, logical_time_ms: lsn, input: { type: 'message', summary: `${history[1]}/${history[2]}` }, outcome: 'ok', writes: [], sql_changes: 0, fuel_used: 1, effects: 0 }];
    return { status: 200, body: { turns, next: lsn === 2 ? '2' : null } };
  }
  if (url.pathname === '/v1/dead-letters') {
    listAuth.push(req.headers.authorization || null);
    return { status: 200, body: letters(url.searchParams.get('after'), url.searchParams.get('from')) };
  }
  const resend = url.pathname.match(/^\/v1\/dead-letters\/(dl\d+)\/resend$/);
  if (resend && req.method === 'POST') {
    if (JSON.parse(body).dry_run) return { status: 200, body: { dry_run: true, turn_id: null, outcome: null, reply: null } };
    const turn = `main:${900 + resent.size}`;
    resent.set(resend[1], turn);
    return { status: 200, body: { dry_run: false, turn_id: turn, outcome: { kind: 'committed' } } };
  }
  return { status: 404, body: { error: { code: 'NOT_FOUND', message: url.pathname } } };
}

const READ = (section) => `(() => {
  const node = document.getElementById(${JSON.stringify(section)});
  return {
    rows: node ? [...node.querySelectorAll('tbody tr')].map((tr) => [...tr.children].map((td) => td.textContent)) : null,
    buttons: node ? [...node.querySelectorAll('button[id]')].map((b) => b.id) : null,
    status: document.getElementById('status')?.textContent,
    session: document.getElementById('session-status')?.textContent,
    error: document.getElementById('error')?.textContent,
    busy: node ? node.getAttribute('aria-busy') : null,
  };
})()`;

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, DRIVER)) return;
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const send = (reply) => {
        res.writeHead(reply.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...reply.headers });
        res.end(reply.raw ?? JSON.stringify(reply.body));
      };
      const entry = held.get(`${req.method} ${url.pathname}${url.search}`);
      // Chrome can silently retry a POST whose socket died with no answer,
      // once per pooled socket. The daemon would answer that second request:
      // kill it, so the app sees only the first one's lost answer.
      if (entry?.dropped) { res.destroy(); return; }
      if (entry && !entry.release) {
        entry.release = () => {
          if (!entry.reply?.drop) return send(entry.reply ?? answer(req, url, body));
          entry.dropped = true;
          res.destroy();
        };
        entry.arrive();
        return;
      }
      send(answer(req, url, body));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#history`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  const violations = () => axeViolations(page.send);
  const named = (id) => accessible(page.send, `document.getElementById(${JSON.stringify(id)})`);
  async function until(what, check, detail) {
    let last = null;
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      last = await evaluate(what);
      if (last && check(last)) return last;
    }
    throw new Error(`timeout: ${detail}: ${JSON.stringify(last)}`);
  }
  const shown = (section, ready, detail) => until(READ(section), ready, detail);
  const settled = (fragment) => evaluate(`window.__settled.filter((url) => url.includes(${JSON.stringify(fragment)})).length`);
  async function release(entry, fragment) {
    const before = await settled(fragment);
    entry.release();
    await until(`window.__settled.filter((url) => url.includes(${JSON.stringify(fragment)})).length`, (n) => n > before, `read ${fragment}`);
  }
  const filter = (kind) => evaluate(`document.getElementById('actor-kind').value = ${JSON.stringify(kind)}; document.getElementById('actor-filter').requestSubmit()`);
  const signIn = (bearer) => evaluate(`document.getElementById('bearer-token').value = ${JSON.stringify(bearer)}; document.getElementById('token-form').requestSubmit()`);
  async function openLetter(id) {
    await evaluate(`[...document.querySelectorAll('[data-testid="deadletter-open"]')].find((b) => b.textContent === ${JSON.stringify(id)}).click()`);
    await until(`document.getElementById('resend-form') !== null && document.querySelector('#deadletter-detail h2').textContent`, (h) => h === `Dead letter ${id}`, `open ${id}`);
  }
  const resendNow = (dryRun = false) => evaluate(`(() => {
    document.getElementById('resend-reason').value = 'retry';
    document.getElementById('resend-dry-run').checked = ${dryRun};
    document.getElementById('resend-form').requestSubmit();
  })()`);
  const loaded = (x) => x.status === 'Dead letters loaded.' && x.rows && x.rows.length > 0;
  const failing = (name, what) => hold(name, { status: 500, body: { error: { code: 'INTERNAL', message: `Synthetic failure of ${what}.` } } });
  // Holds a request to close its connection without an answer, as a proxy or
  // a restarting daemon does while a real mutation is pending. Its release
  // sends nothing to wait for: wait for what the page reports instead.
  const drop = (name) => hold(name, { drop: true });
  const REPORT = `(() => {
    const box = document.getElementById('error');
    return { error: box.textContent, hidden: box.hidden, status: document.getElementById('status').textContent, focus: document.activeElement?.id || null };
  })()`;
  const reported = (what) => ({ error: `INTERNAL\nSynthetic failure of ${what}.`, hidden: false, status: 'Operation failed. See the error above.', focus: 'error' });
  // Clicks a control as a pointer does, which focuses it first.
  const press = (control) => evaluate(`(() => { const node = ${control}; node.focus(); node.click(); })()`);
  const type = (text) => page.send('Input.insertText', { text });
  const actorButton = (name) => `[...document.querySelectorAll('[data-testid="actor-open"]')].find((b) => b.textContent === ${JSON.stringify(name)})`;
  try {
    // An older actor filter's answer arrives after the newer one's.
    let v = await shown('actors', (x) => x.status === 'History loaded.' && x.rows && x.rows.length > 0, 'history');
    assert.deepEqual(await named('actor-history'), { role: 'region', name: 'Actor history' }, 'actor history before a load is not named by its heading');
    for (const [control, query, turn] of [
      [actorButton('counter/a1'), '', 'main:2'],
      [`document.getElementById('history-next')`, '&before=2', 'main:1'],
    ]) {
      const history = hold(`GET /v1/actors/counter/a1/history?limit=50${query}`);
      await press(control);
      await history.arrived;
      await evaluate(`document.getElementById('actor-kind').focus(); document.getElementById('actor-kind').select()`);
      await type('cou');
      await release(history, '/counter/a1/history');
      assert.equal((await evaluate(READ('actor-history'))).rows[0][0], turn);
      assert.equal((await evaluate(REPORT)).focus, 'actor-kind', 'loading turns took focus from Actor kind');
      await type('nter');
      assert.equal(await evaluate(`document.getElementById('actor-kind').value`), 'counter');
    }

    const slow = hold('GET /v1/actors?limit=50&kind=slow');
    await filter('slow');
    await slow.arrived;
    await filter('fast');
    v = await shown('actors', (x) => x.rows[0]?.[0] === 'fast/a1', 'fast filter');
    await release(slow, 'kind=slow');
    v = await evaluate(READ('actors'));
    assert.deepEqual(v.rows.map((row) => row[0]), ['fast/a1'], 'the older filter replaced the newer one');
    assert.equal(await evaluate(`document.getElementById('actor-kind').value`), 'fast');
    const failed = failing('GET /v1/actors?limit=50&kind=gone', 'a filter two others replaced');
    await filter('gone');
    await failed.arrived;
    const replaced = hold('GET /v1/actors?limit=50&kind=other');
    await filter('other');
    await replaced.arrived;
    const replacing = hold('GET /v1/actors?limit=50&kind=fast');
    await filter('fast');
    await replacing.arrived;
    await release(failed, 'kind=gone');
    await release(replaced, 'kind=other');
    assert.equal((await evaluate(READ('actors'))).busy, 'true', 'the answers to replaced filters ended the busy state of the filter in flight');
    await release(replacing, 'kind=fast');
    v = await evaluate(READ('actors'));
    assert.deepEqual({ rows: v.rows.map((row) => row[0]), busy: v.busy, status: v.status, error: v.error }, { rows: ['fast/a1'], busy: 'false', status: 'Loaded 1 actors.', error: '' }, 'the latest filter');

    // A filter clears the open actor's history; paging the actor list keeps it.
    const PROMPT = { heading: 'Actor history', text: 'Actor historySelect an actor to read its turns.', buttons: [] };
    const HISTORY = `(() => {
      const node = document.getElementById('actor-history');
      return {
        heading: node.querySelector('h2')?.textContent, text: node.textContent,
        buttons: [...node.querySelectorAll('button[id]')].map((b) => b.id),
        rows: [...node.querySelectorAll('tbody tr')].map((tr) => tr.children[0].textContent),
        status: document.getElementById('status')?.textContent, busy: node.getAttribute('aria-busy'),
      };
    })()`;
    const openActor = async (name) => {
      await evaluate(`[...document.querySelectorAll('[data-testid="actor-open"]')].find((b) => b.textContent === ${JSON.stringify(name)}).click()`);
      return until(HISTORY, (x) => x.heading === `Actor history: ${name}` && x.buttons.includes('history-next'), `open ${name}`);
    };
    const prompt = (x) => ({ heading: x.heading, text: x.text, buttons: x.buttons });
    const loading = (name) => ({ heading: `Actor history: ${name}`, text: `Actor history: ${name}Loading turns…`, buttons: [], rows: [], status: 'Loading turns…', busy: 'true' });
    const RETRY = 'Retry loading turns';
    const failedLoad = (name) => ({ ...PROMPT, text: `${PROMPT.text}Could not load the turns of ${name}.${RETRY}`, buttons: ['history-retry'], rows: [], status: 'Operation failed. See the error above.', busy: 'false' });
    const RECOVERED = { error: '', hidden: true, status: 'Loaded 1 turns.', focus: 'actor-history' };
    v = await openActor('fast/a1');
    assert.deepEqual(v.buttons, ['history-next']);
    await evaluate(`document.getElementById('actors-next').click()`);
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'fast/a2', 'Next actors');
    await evaluate(`document.getElementById('actors-first').click()`);
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'fast/a1' && x.buttons.includes('actors-next'), 'First actors');
    v = await evaluate(HISTORY);
    assert.equal(v.heading, 'Actor history: fast/a1', 'paging the actor list cleared the open history');
    assert.deepEqual(v.buttons, ['history-next']);
    await filter('other');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'other/a1', 'other filter');
    assert.deepEqual(prompt(await evaluate(HISTORY)), PROMPT, 'the filter left the previous actor\'s history');
    assert.deepEqual(await named('actor-history'), { role: 'region', name: 'Actor history' }, 'the prompt the filter put back is not named by its heading');

    // Chrome removes even percent-encoded dot segments (#1723). The
    // fixture echoes the actual request path in the turn's input.
    await filter('dots');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'dots/.', 'dot keys');
    for (const [key, segment] of dotKeys) {
      v = await openActor(`dots/${key}`);
      assert.equal(v.status, 'Loaded 1 turns.');
      const history = await evaluate(READ('actor-history'));
      assert.equal(history.rows[0][2], `message: dots/${segment}`);
    }

    // An "Older turns" answer in flight when a filter is submitted.
    await filter('fast');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'fast/a1', 'fast filter again');
    await openActor('fast/a1');
    const older = hold('GET /v1/actors/fast/a1/history?limit=50&before=2');
    await evaluate(`document.getElementById('history-next').click()`);
    await older.arrived;
    await filter('other');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'other/a1', 'filter during Older turns');
    v = await evaluate(HISTORY);
    assert.deepEqual({ busy: v.busy, status: v.status }, { busy: 'false', status: 'Loaded 1 actors.' }, 'the filter left the section busy or loading');
    await release(older, '/fast/a1/history');
    assert.deepEqual(prompt(await evaluate(HISTORY)), PROMPT, 'an older history answer filled the section after the filter');

    // A history load that fails after a filter replaced it reports nothing.
    await filter('fast');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'fast/a1', 'fast filter before a failing history load');
    let late = failing('GET /v1/actors/fast/a1/history?limit=50', 'a history load a filter replaced');
    await press(actorButton('fast/a1'));
    await late.arrived;
    await filter('other');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'other/a1', 'filter during a failing history load');
    let before = await evaluate(REPORT);
    await release(late, '/fast/a1/history');
    assert.deepEqual(await evaluate(REPORT), before, 'a history load a filter replaced reported its failure');
    v = await evaluate(HISTORY);
    assert.deepEqual(prompt(v), PROMPT);
    assert.deepEqual({ busy: v.busy, status: v.status }, { busy: 'false', status: 'Loaded 1 actors.' }, 'the filter left the section busy or loading while a failing load was in flight');

    // An actor page that fails after First replaced it reports nothing: Next
    // from the middle page, then First.
    await press(`document.getElementById('actors-next')`);
    v = await shown('actors', (x) => x.rows?.[0]?.[0] === 'other/a2', 'the middle actor page');
    assert.deepEqual(v.buttons, ['actors-first', 'actors-next']);
    late = failing('GET /v1/actors?limit=50&kind=other&after=other%2Fa2', 'an actor page First replaced');
    await press(`document.getElementById('actors-next')`);
    await late.arrived;
    await press(`document.getElementById('actors-first')`);
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'other/a1', 'First during a failing Next');
    before = await evaluate(REPORT);
    await release(late, 'after=other%2Fa2');
    assert.deepEqual(await evaluate(REPORT), before, 'an actor page First replaced reported its failure');
    assert.deepEqual((await evaluate(READ('actors'))).rows.map((row) => row[0]), ['other/a1']);

    // The failure of the latest actor page or history load still reports.
    late = failing('GET /v1/actors?limit=50&kind=other&after=other%2Fa1', 'the latest actor page');
    await press(`document.getElementById('actors-next')`);
    await late.arrived;
    await release(late, 'after=other%2Fa1');
    assert.deepEqual(await evaluate(REPORT), reported('the latest actor page'));
    assert.equal((await evaluate(READ('actors'))).busy, 'false', 'a failed actor page left the list busy');
    late = failing('GET /v1/actors/other/a1/history?limit=50', 'the latest history load');
    await press(actorButton('other/a1'));
    await late.arrived;
    assert.deepEqual(await evaluate(HISTORY), loading('other/a1'), 'a history load in flight');
    assert.deepEqual(await named('actor-history'), { role: 'region', name: 'Actor history: other/a1' }, 'a history load in flight is not named by its heading');
    await release(late, '/other/a1/history');
    assert.deepEqual(await evaluate(REPORT), reported('the latest history load'));
    assert.deepEqual(await evaluate(HISTORY), failedLoad('other/a1'), 'a failed history load');

    await press(`document.getElementById('history-retry')`);
    await until(HISTORY, (x) => x.heading === 'Actor history: other/a1' && x.buttons.includes('history-next'), 'the retried history load');
    assert.deepEqual(await evaluate(REPORT), RECOVERED, 'a successful load after a failed one');

    // A failed Older turns keeps the turns on screen, with a retry of that page.
    late = failing('GET /v1/actors/other/a1/history?limit=50&before=2', 'an older page');
    await press(`document.getElementById('history-next')`);
    await late.arrived;
    assert.deepEqual(await evaluate(HISTORY), loading('other/a1'), 'an older page in flight');
    await release(late, '/other/a1/history');
    assert.deepEqual(await evaluate(REPORT), reported('an older page'));
    v = await evaluate(HISTORY);
    assert.deepEqual({ rows: v.rows, buttons: v.buttons, busy: v.busy }, { rows: ['main:2'], buttons: ['history-next', 'history-retry'], busy: 'false' }, 'a failed older page');
    assert.ok(v.text.endsWith('Could not load older turns of other/a1.Retry loading turns'), v.text);
    await press(`document.getElementById('history-retry')`);
    v = await until(HISTORY, (x) => x.buttons.includes('history-newest'), 'the retried older page');
    assert.deepEqual({ rows: v.rows, status: v.status, busy: v.busy }, { rows: ['main:1'], status: 'Loaded 1 turns.', busy: 'false' }, 'the retried older page');
    assert.deepEqual(await evaluate(REPORT), RECOVERED, 'a successful older page after a failed one');

    // A load another load replaced leaves neither its placeholder nor the
    // busy state behind: a newer load that fails puts back what the section
    // showed before the first one started, and the answer of the first
    // changes nothing after it.
    await filter('dots');
    await shown('actors', (x) => x.rows?.[0]?.[0] === 'dots/.', 'dot keys again');
    const page = await openActor('dots/.');
    const olderDots = hold('GET /v1/actors/dots/%2F./history?limit=50&before=2');
    await press(`document.getElementById('history-next')`);
    await olderDots.arrived;
    assert.deepEqual(await evaluate(HISTORY), loading('dots/.'));
    late = failing('GET /v1/actors/dots/a%20b/history?limit=50', 'a load that replaced another');
    await press(actorButton('dots/a b'));
    await late.arrived;
    await release(late, '/a%20b/history');
    assert.deepEqual(await evaluate(REPORT), reported('a load that replaced another'));
    v = await evaluate(HISTORY);
    assert.deepEqual({ text: v.text, buttons: v.buttons, busy: v.busy, status: v.status }, { text: `${page.text}Could not load the turns of dots/a b.${RETRY}`, buttons: ['history-next', 'history-retry'], busy: 'false', status: 'Operation failed. See the error above.' }, 'a failed load that replaced another');
    const kept = [await evaluate(HISTORY), await evaluate(REPORT)];
    await release(olderDots, '/%2F./history');
    assert.deepEqual([await evaluate(HISTORY), await evaluate(REPORT)], kept, 'the replaced load changed the page after a newer one failed');

    // Two loads in flight and then a filter: the status line is what it
    // said before the first, and neither answer changes it.
    await press(`document.getElementById('history-retry')`);
    await until(HISTORY, (x) => x.heading === 'Actor history: dots/a b' && x.buttons.includes('history-next'), 'the retried load that replaced another');
    const first = hold('GET /v1/actors/dots/a%20b/history?limit=50&before=2');
    await press(`document.getElementById('history-next')`);
    await first.arrived;
    const second = hold('GET /v1/actors/dots/%2F./history?limit=50');
    await press(actorButton('dots/.'));
    await second.arrived;
    const filtered = hold('GET /v1/actors?limit=50&kind=fast');
    await filter('fast');
    await filtered.arrived;
    v = await evaluate(READ('actors'));
    assert.deepEqual({ busy: v.busy, status: v.status }, { busy: 'true', status: 'Loaded 1 turns.' }, 'the filter left the status line loading');
    await release(filtered, 'kind=fast');
    v = await shown('actors', (x) => x.rows?.[0]?.[0] === 'fast/a1', 'a filter during two history loads');
    assert.deepEqual({ busy: v.busy, status: v.status }, { busy: 'false', status: 'Loaded 1 actors.' }, 'the filter did not say what it loaded');
    await release(first, '/a%20b/history');
    await release(second, '/%2F./history');
    assert.equal((await evaluate(HISTORY)).status, 'Loaded 1 actors.', 'a replaced load changed the status line');

    // What a failed load puts back after a filter is the filter's prompt,
    // not the actor the filter closed.
    late = failing('GET /v1/actors/fast/a1/history?limit=50', 'the first actor after a filter');
    await press(actorButton('fast/a1'));
    await late.arrived;
    await release(late, '/fast/a1/history');
    assert.deepEqual(await evaluate(HISTORY), failedLoad('fast/a1'), 'a failed load after a filter');

    // A load that succeeds ends only the failure a history load reported,
    // and ends it once. An error of something else stays, with the text of
    // the failure that ended: a daemon that cannot be reached gives every
    // request the same message, and "may have been sent" must stay too.
    await press(actorButton('fast/a1'));
    await until(HISTORY, (x) => x.heading === 'Actor history: fast/a1' && x.buttons.includes('history-next'), 'a history load after a failed one');
    assert.deepEqual(await evaluate(REPORT), RECOVERED, 'a successful load ended its section\'s failure');
    late = failing('GET /v1/actors?limit=50&kind=fast&after=fast%2Fa1', 'the first actor after a filter');
    await press(`document.getElementById('actors-next')`);
    await late.arrived;
    await release(late, 'after=fast%2Fa1');
    assert.deepEqual(await evaluate(REPORT), reported('the first actor after a filter'));
    await press(actorButton('fast/a1'));
    await until(HISTORY, (x) => x.heading === 'Actor history: fast/a1' && x.buttons.includes('history-next'), 'a history load after another failure');
    assert.deepEqual(await evaluate(REPORT), { ...reported('the first actor after a filter'), status: 'Loaded 1 turns.', focus: 'actor-history' }, 'a history load hid the failure of something else');

    const firstPage = hold('GET /v1/dead-letters?limit=50');
    await evaluate(`location.hash = '#deadletters/dl051'`);
    await firstPage.arrived;
    await evaluate(`document.getElementById('logout-reason').focus()`);
    await type('end ');
    await release(firstPage, '/v1/dead-letters?limit=50');
    assert.deepEqual(await named('deadletter-detail'), { role: 'region', name: 'Dead letter dl051 not found' });
    const missing = await evaluate(REPORT);
    assert.equal(missing.focus, 'logout-reason', 'a missing dead letter took focus from Logout reason');
    assert.match(missing.status, /Dead letter not found/);
    await type('shift');
    assert.equal(await evaluate(`document.getElementById('logout-reason').value`), 'end shift');

    // A Next in flight while a resend reloads the first page.
    await evaluate(`location.hash = '#deadletters'`);
    v = await shown('deadletter-list', loaded, 'dead letters');
    assert.deepEqual(v.buttons, ['deadletters-next']);
    await openLetter('dl000');
    const next = hold('GET /v1/dead-letters?limit=50&after=dl049');
    await evaluate(`document.getElementById('deadletters-next').click()`);
    await next.arrived;
    await resendNow();
    v = await shown('deadletter-list', (x) => x.rows?.[0]?.[4] === 'main:900', 'the reload after the resend');
    await release(next, 'after=dl049');
    v = await evaluate(READ('deadletter-list'));
    assert.equal(v.rows[0][0], 'dl000', 'the older Next replaced the reload');
    assert.equal(v.rows[0][4], letters().dead_letters[0].resent_as, 'Resent as differs from GET /v1/dead-letters');
    assert.deepEqual(v.buttons, ['deadletters-next']);
    assert.equal(v.error, '');

    // A dead-letter page that fails after a resend's reload replaced it
    // reports nothing; the failure of the latest page still reports.
    await openLetter('dl003');
    late = failing('GET /v1/dead-letters?limit=50&after=dl049', 'a dead-letter page a reload replaced');
    await press(`document.getElementById('deadletters-next')`);
    await late.arrived;
    await resendNow();
    await shown('deadletter-list', (x) => x.rows?.[3]?.[4] === resent.get('dl003') && x.status === 'Resend dead letter completed.', 'the reload after the second resend');
    before = await evaluate(REPORT);
    await release(late, 'after=dl049');
    assert.deepEqual(await evaluate(REPORT), before, 'a dead-letter page a reload replaced reported its failure');
    assert.equal((await evaluate(READ('deadletter-list'))).rows[0][0], 'dl000');
    late = failing('GET /v1/dead-letters?limit=50&after=dl049', 'the latest dead-letter page');
    await press(`document.getElementById('deadletters-next')`);
    await late.arrived;
    await release(late, 'after=dl049');
    assert.deepEqual(await evaluate(REPORT), reported('the latest dead-letter page'));
    assert.equal((await evaluate(READ('deadletter-list'))).busy, 'false', 'a failed dead-letter page left the list busy');

    // A real resend sent with one bearer is refused after the next bearer is in.
    let bearer = 'first';
    await signIn(bearer);
    await shown('deadletter-list', (x) => loaded(x) && x.session.startsWith('Bearer token.'), 'signed in');
    await press(`document.getElementById('deadletters-first')`);
    await shown('deadletter-list', (x) => x.rows?.[0]?.[0] === 'dl000', 'first page after sign-in');
    for (const [letter, refusal, shows] of [
      ['dl001', { status: 401, body: { error: { code: 'UNAUTHENTICATED', message: 'Synthetic auth failure.' } } }, 'UNAUTHENTICATED'],
      ['dl002', { status: 401, raw: 'not-json' }, 'invalid JSON response (HTTP 401)'],
    ]) {
      await openLetter(letter);
      const post = hold(`POST /v1/dead-letters/${letter}/resend`, refusal);
      await resendNow();
      await post.arrived;
      bearer = `${bearer}-next`;
      const lists = listAuth.length;
      await signIn(bearer);
      await shown('deadletter-list', (x) => loaded(x) && listAuth.length > lists, `signed in as ${bearer}`);
      await release(post, `/${letter}/resend`);
      v = await evaluate(READ('deadletter-list'));
      assert.ok(v.session.startsWith('Bearer token.'), `the older request's 401 cleared the sign-in: ${v.session}`);
      assert.ok(v.rows && v.rows.length > 0, 'the older request\'s 401 cleared the view');
      assert.ok(v.error.includes(shows), `the refused resend is not reported: ${v.error}`);
      const lists2 = listAuth.length;
      await evaluate(`document.getElementById('refresh-button').click()`);
      await shown('deadletter-list', (x) => loaded(x) && listAuth.length > lists2, 'refresh');
      assert.equal(listAuth[listAuth.length - 1], `Bearer ${bearer}`, 'the bearer in memory is not the one submitted last');
    }

    const DETAIL = `(() => {
      const node = document.getElementById('deadletter-detail');
      return { heading: node.querySelector('h2')?.textContent, form: document.getElementById('resend-form') !== null, resent: node.querySelector('[data-testid="turn-open"]')?.textContent ?? null, focus: document.activeElement?.id || null };
    })()`;
    const focusReason = () => evaluate(`document.getElementById('resend-reason').focus()`);
    const displayedResend = async (id) => (await evaluate(READ('deadletter-list'))).rows.find(([key]) => key === id)[4];
    const reopen = (id) => evaluate(`[...document.querySelectorAll('[data-testid="deadletter-open"]')].find((b) => b.textContent === ${JSON.stringify(id)}).click()`);
    async function blocked(id, message) {
      const detail = await evaluate(DETAIL);
      if (detail.form) await resendNow();
      assert.equal(await evaluate(`window.__resends.filter((url) => url === '/v1/dead-letters/${id}/resend').length`), 1, `second resend of ${id}`);
      assert.equal(detail.heading, `Dead letter ${id}`);
      assert.equal(detail.form, false);
      assert.equal(await evaluate(`document.querySelector('#deadletter-detail .notice')?.textContent`), message);
    }
    const pending = 'Resend in progress. Wait for the result.';
    const dryPost = 'POST /v1/dead-letters/dl004/resend';
    for (const [index, fail] of [[5, false], [6, true]]) {
      const letter = `dl${pad(index)}`;
      await openLetter('dl004');
      const dry = fail ? failing(dryPost, 'a replaced dry run') : hold(dryPost);
      await resendNow(true);
      await dry.arrived;
      assert.equal((await evaluate(REPORT)).status, 'Working…');
      await openLetter(letter);
      assert.notEqual((await evaluate(REPORT)).status, 'Working…', 'the previous dry run still says it is busy');
      await focusReason();
      await resendNow();
      await shown('deadletter-list', (x) => x.rows?.[index]?.[4] === resent.get(letter) && x.status === 'Resend dead letter completed.', `resend of ${letter}`);
      await release(dry, '/dl004/resend');
      assert.deepEqual(await evaluate(REPORT), { error: '', hidden: true, status: 'Resend dead letter completed.', focus: 'resend-reason' });
      assert.deepEqual(await evaluate(DETAIL), { heading: `Dead letter ${letter}`, form: true, resent: resent.get(letter), focus: 'resend-reason' });
      assert.equal(resent.has('dl004'), false);
    }
    const refresh = () => press(`document.getElementById('refresh-button')`);
    await openLetter('dl010');
    let post = hold('POST /v1/dead-letters/dl010/resend');
    await resendNow();
    await post.arrived;
    await resendNow();
    await openLetter('dl009');
    await reopen('dl010');
    await blocked('dl010', pending);
    assert.deepEqual(await violations(), [], 'WCAG violations for a pending resend');
    await release(post, '/dl010/resend');
    assert.ok(resent.get('dl010'));
    v = await shown('deadletter-list', (x) => x.rows?.[10]?.[4] === resent.get('dl010'), 'the reload after a resend whose letter was opened again');
    assert.equal(v.status, 'Resend dead letter dl010 completed.');
    assert.equal(v.error, '');
    assert.deepEqual(await evaluate(DETAIL), { heading: 'Dead letter dl010', form: false, resent: resent.get('dl010'), focus: 'deadletter-detail' });
    // Another letter opened: it and the focus in its form stay, and the
    // resent letter, opened again, shows its new turn.
    await openLetter('dl011');
    post = hold('POST /v1/dead-letters/dl011/resend');
    await resendNow();
    await post.arrived;
    await openLetter('dl012');
    await focusReason();
    await release(post, '/dl011/resend');
    assert.ok(resent.get('dl011'));
    v = await shown('deadletter-list', (x) => x.rows?.[11]?.[4] === resent.get('dl011'), 'the reload after a resend whose form another letter replaced');
    assert.equal(v.status, 'Resend dead letter dl011 completed.');
    assert.equal(v.error, '');
    assert.deepEqual(await evaluate(DETAIL), { heading: 'Dead letter dl012', form: true, resent: null, focus: 'resend-reason' });
    await reopen('dl011');
    assert.deepEqual(await evaluate(DETAIL), { heading: 'Dead letter dl011', form: false, resent: resent.get('dl011'), focus: 'deadletter-detail' });
    // A reload that fails after such a resend reports its own failure, not
    // the resend's, and the letter still shows its new turn.
    await openLetter('dl013');
    post = hold('POST /v1/dead-letters/dl013/resend');
    await resendNow();
    await post.arrived;
    await openLetter('dl014');
    late = failing('GET /v1/dead-letters?limit=50', 'the reload after a resend');
    await release(post, '/dl013/resend');
    await late.arrived;
    await release(late, '/v1/dead-letters?limit=50');
    assert.deepEqual(await evaluate(REPORT), { ...reported('the reload after a resend'), status: 'Resend dead letter dl013 completed.' });
    await reopen('dl013');
    assert.deepEqual(await evaluate(DETAIL), { heading: 'Dead letter dl013', form: false, resent: resent.get('dl013'), focus: 'deadletter-detail' });
    // A resend that fails after its form was replaced reports the failure
    // and leaves its letter to be resent.
    await openLetter('dl015');
    post = failing('POST /v1/dead-letters/dl015/resend', 'a resend whose form was replaced');
    await resendNow();
    await post.arrived;
    await openLetter('dl016');
    await reopen('dl015');
    await blocked('dl015', pending);
    await release(post, '/dl015/resend');
    assert.deepEqual(await evaluate(REPORT), { ...reported('a resend whose form was replaced'), status: 'Resend dead letter dl015 failed. See the error above.' });
    assert.equal(await evaluate(`document.getElementById('resend-button').disabled`), false);
    assert.equal((await evaluate(READ('deadletter-list'))).rows[15][4], '—');
    await openLetter('dl015');
    // A resend that returns after the view was left: the page says that it
    // completed and reports nothing else, and the list loaded on return
    // shows the new turn.
    await openLetter('dl017');
    post = hold('POST /v1/dead-letters/dl017/resend');
    await resendNow();
    await post.arrived;
    await evaluate(`location.hash = '#history'`);
    await shown('actors', (x) => x.status === 'History loaded.', 'history while a resend is in flight');
    await release(post, '/dl017/resend');
    assert.deepEqual(await evaluate(REPORT), { error: '', hidden: true, status: 'History loaded. Resend dead letter dl017 completed.', focus: 'view-title' });
    await evaluate(`location.hash = '#deadletters'`);
    await shown('deadletter-list', (x) => loaded(x) && x.rows[17][4] === resent.get('dl017'), 'the list after returning to dead letters');
    // A resend that returns after Refresh rebuilt the view, whose list was
    // loaded before the resend was recorded: the view on screen shows the
    // new turn, in the list and in that letter, open again, and focus
    // outside the letter stays.
    await openLetter('dl018');
    post = hold('POST /v1/dead-letters/dl018/resend');
    await resendNow();
    await post.arrived;
    await press(`document.getElementById('refresh-button')`);
    v = await shown('deadletter-list', loaded, 'Refresh while a resend is in flight');
    assert.equal(v.rows[0][0], 'dl018');
    assert.equal(v.rows[0][4], '—');
    await blocked('dl018', pending);
    await evaluate(`document.getElementById('refresh-button').focus()`);
    await release(post, '/dl018/resend');
    v = await shown('deadletter-list', (x) => x.rows?.[18]?.[4] === resent.get('dl018'), 'the reload after a resend that Refresh replaced');
    assert.equal(v.status, 'Dead letters loaded. Resend dead letter dl018 completed.');
    assert.equal(v.error, '');
    assert.deepEqual(await evaluate(DETAIL), { heading: 'Dead letter dl018', form: false, resent: resent.get('dl018'), focus: 'refresh-button' });
    // A real resend whose connection closes before its answer (issue 1909):
    // the server may have resent the letter. The form is not offered again,
    // and one that outlives Refresh says it may have been sent. Neither
    // marks the letter resent: only the daemon knows whether it did.
    const LOST = 'Resend dead letter may have been sent';
    const REFRESH = 'Refresh the Dead letters view to see whether the letter is marked resent.';
    const lostReport = (label, prefix = '') => ({
      error: `${label}: the API did not answer, so the server may have made the change. ${REFRESH}`,
      hidden: false, focus: 'error', status: `${prefix}${label}. ${REFRESH} See the error above.`,
    });
    await openLetter('dl019');
    await resendNow(true);
    await until(`document.getElementById('resend-result').textContent`, (text) => text.includes('nothing changed'), 'successful dry run');
    post = drop('POST /v1/dead-letters/dl019/resend');
    await resendNow();
    await post.arrived;
    assert.equal(await evaluate(`document.getElementById('resend-result').textContent`), '', 'dry run still shown during a real resend');
    await post.release();
    assert.deepEqual(await until(REPORT, (x) => !x.hidden, 'a resend whose answer was lost'), lostReport(LOST));
    assert.equal(await evaluate(`document.getElementById('resend-result').textContent`), '', 'lost resend still says nothing changed');
    assert.equal(await evaluate(`document.getElementById('resend-button').disabled`), true, 'the form offers the resend again');
    assert.equal(await evaluate(`document.getElementById('resend-scope').textContent`), `${LOST}. ${REFRESH}`, 'the disabled button does not say why');
    assert.equal((await evaluate(READ('deadletter-list'))).rows[19][4], '—');
    await resendNow();
    await openLetter('dl009');
    await reopen('dl019');
    await blocked('dl019', `${LOST}. ${REFRESH}`);
    assert.deepEqual(await violations(), [], 'WCAG violations for an uncertain resend');
    await refresh();
    await shown('deadletter-list', (x) => loaded(x) && x.rows[0][0] === 'dl019', 'refresh of an unrecorded resend');
    held.delete('POST /v1/dead-letters/dl019/resend');
    await resendNow();
    await shown('deadletter-list', (x) => resent.has('dl019') && x.rows?.[19]?.[4] === resent.get('dl019') && x.busy === 'false', 'retry after a fresh read of the letter');
    await openLetter('dl020');
    post = drop('POST /v1/dead-letters/dl020/resend');
    await resendNow();
    await post.arrived;
    await press(`document.getElementById('refresh-button')`);
    await shown('deadletter-list', loaded, 'Refresh while a resend is in flight');
    await post.release();
    const detachedLost = 'Resend dead letter dl020 may have been sent';
    assert.deepEqual(await until(REPORT, (x) => !x.hidden, 'a resend whose answer was lost after Refresh'), lostReport(detachedLost, 'Dead letters loaded. '));
    assert.equal(await displayedResend('dl020'), '—');
    await blocked('dl020', `${detachedLost}. ${REFRESH}`);
    await reopen('dl020');
    await blocked('dl020', `${detachedLost}. ${REFRESH}`);
    resent.set('dl020', 'main:820');
    await refresh();
    await shown('deadletter-list', (x) => loaded(x) && x.rows[0][4] === 'main:820', 'refresh of a recorded resend');
    assert.deepEqual(await evaluate(DETAIL), { heading: 'Dead letter dl020', form: false, resent: 'main:820', focus: 'view-title' });
    await openLetter('dl021');
    const cancelled = hold('GET /v1/dead-letters?limit=50');
    await resendNow();
    await cancelled.arrived;
    await press(`document.getElementById('refresh-button')`);
    await shown('deadletter-list', (x) => x.rows?.[0]?.[0] === 'dl021' && x.rows[0][4] === resent.get('dl021'), 'Refresh during the reload after a resend on screen');
    cancelled.release();
    assert.deepEqual(await evaluate(REPORT), { error: '', hidden: true, status: 'Dead letters loaded.', focus: 'view-title' }, 'Refresh during the reload after a resend on screen reported the resend');
    const RESEND = `(() => ({
      result: [...document.querySelectorAll('#resend-result h3, #resend-result [data-testid="turn-open"]')].map((node) => node.textContent),
      explanation: document.getElementById('resend-scope').textContent,
      disabled: document.getElementById('resend-button').disabled,
    }))()`;
    for (const [letter, failure, error] of [
      ['dl022', () => failing('GET /v1/dead-letters?limit=50', 'the reload after a resend on screen'), 'INTERNAL\nSynthetic failure of the reload after a resend on screen.'],
      ['dl023', () => drop('GET /v1/dead-letters?limit=50'), 'The API could not be reached. Check the connection and try again.'],
    ]) {
      await openLetter(letter);
      const reload = failure();
      await resendNow();
      await reload.arrived;
      reload.release();
      v = await until(REPORT, (x) => !x.hidden, `the failed reload after the resend of ${letter}`);
      assert.deepEqual(v, { error, hidden: false, status: 'Resend dead letter completed.', focus: 'error' }, `the failed reload changed the report of the resend of ${letter}`);
      assert.deepEqual(await evaluate(RESEND), { result: ['Resend dead letter result', resent.get(letter)], explanation: 'This input has been resent. Select its new turn to inspect the outcome.', disabled: true }, `the failed reload changed the result of the resend of ${letter}`);
      assert.deepEqual(await violations(), [], `WCAG violations with the result of the resend of ${letter} and the error of its reload`);
    }
    held.delete('GET /v1/dead-letters?limit=50');
    for (const [index, status, code, message, turn] of [
      [24, 500, 'INTERNAL', 'The reply exceeds the output limit.', 'main:802'],
      [25, 503, 'SECRET_UNAVAILABLE', 'Secret inventory unavailable.', 'main:1:803'],
    ]) {
      const letter = `dl${pad(index)}`;
      await openLetter(letter);
      post = hold(`POST /v1/dead-letters/${letter}/resend`, { status, headers: { 'Kronik-Turn-Id': turn }, body: { error: { code, message } } });
      await resendNow();
      await post.arrived;
      resent.set(letter, turn);
      const reads = listAuth.length;
      await release(post, `/${letter}/resend`);
      assert.deepEqual(await evaluate(REPORT), {
        error: `${code}\n${message}`, hidden: false, focus: 'error',
        status: `Resend dead letter completed as ${turn}. Reply unavailable.`,
      });
      assert.equal(listAuth.length, reads, 'the reply error must not depend on a second scrubbing-sensitive read');
      assert.equal(await displayedResend(letter), turn);
      const detail = await evaluate(DETAIL);
      assert.equal(detail.resent, turn);
      assert.equal(detail.form, false);
      assert.deepEqual(await violations(), [], `WCAG violations for the unavailable reply of ${letter}`);
      await reopen(letter);
      assert.equal((await evaluate(DETAIL)).form, false);
    }
    await openLetter('dl026');
    post = hold('POST /v1/dead-letters/dl026/resend', { status: 503, body: { error: { code: 'SECRET_UNAVAILABLE', message: 'Secret inventory unavailable.' } } });
    await resendNow();
    await post.arrived;
    await release(post, '/dl026/resend');
    assert.equal((await evaluate(REPORT)).status, 'Operation failed. See the error above.');
    assert.equal(await displayedResend('dl026'), '—');
    assert.equal((await evaluate(RESEND)).disabled, false);
    await resendNow();
    await shown('deadletter-list', (x) => x.rows?.[26]?.[4] === resent.get('dl026') && x.busy === 'false', 'retry after a refusal');

    const notLeader = (message) => ({ status: 503, body: { error: { code: 'NOT_LEADER', message } } });
    await openLetter('dl037');
    for (const [dryRun, message] of [
      [true, 'the leader of shard 3 did not return a result for the dry run'],
      [false, 'the member does not lead shard 3 now. The request did not start'],
    ]) {
      post = hold('POST /v1/dead-letters/dl037/resend', notLeader(message));
      await resendNow(dryRun);
      await post.arrived;
      await release(post, '/dl037/resend');
      assert.deepEqual(await evaluate(REPORT), {
        error: `NOT_LEADER\n${message}`, hidden: false, focus: 'error', status: 'Operation failed. See the error above.',
      });
      assert.equal((await evaluate(RESEND)).disabled, false);
      assert.equal(await displayedResend('dl037'), '—');
    }
    await openLetter('dl037');
    await resendNow();
    await shown('deadletter-list', (x) => x.rows?.[37]?.[4] === resent.get('dl037') && x.busy === 'false', 'retry after a remote refusal');

    const lostHeaders = { 'Kronik-Resend-Outcome': 'unknown' };
    await openLetter('dl038');
    post = hold('POST /v1/dead-letters/dl038/resend', {
      ...notLeader('the reply from shard 3 was lost and the resend may have run. Check `kronik dead-letters list`'),
      headers: lostHeaders,
    });
    await resendNow();
    await post.arrived;
    await release(post, '/dl038/resend');
    assert.deepEqual(await evaluate(REPORT), {
      ...lostReport(LOST),
      error: `${LOST}: the reply from the remote shard was lost, so the server may have made the change. ${REFRESH}`,
    });
    assert.deepEqual(await evaluate(RESEND), { result: [], explanation: `${LOST}. ${REFRESH}`, disabled: true });
    assert.equal(await displayedResend('dl038'), '—');
    await resendNow();
    await reopen('dl038');
    await blocked('dl038', `${LOST}. ${REFRESH}`);
    await refresh();
    await shown('deadletter-list', (x) => loaded(x) && x.rows[0][0] === 'dl038', 'fresh read after a lost shard reply');
    await resendNow();
    await shown('deadletter-list', (x) => resent.has('dl038') && x.rows?.[38]?.[4] === resent.get('dl038') && x.busy === 'false', 'retry after a fresh read of an unrecorded remote resend');

    const receipt = { dry_run: false, turn_id: 'main:927', outcome: { kind: 'committed' } };
    const invalid = [
      { status: 204 },
      { status: 200, body: {} },
      { status: 200, body: { ...receipt, dry_run: true } },
      { status: 200, body: { ...receipt, turn_id: null } },
      { status: 200, body: { ...receipt, turn_id: 'main:0' } },
      { status: 200, body: { ...receipt, turn_id: 'main:18446744073709551616' } },
      { status: 200, body: { ...receipt, outcome: null } },
      { status: 200, body: { ...receipt, outcome: { kind: 'unspecified' } } },
      { status: 500, headers: { 'Kronik-Turn-Id': 'not-a-turn' }, body: { error: { code: 'INTERNAL' } } },
      { status: 503, headers: lostHeaders, raw: '{' },
    ];
    for (const [index, reply] of invalid.entries()) {
      const letter = `dl${pad(27 + index)}`;
      await openLetter(letter);
      post = hold(`POST /v1/dead-letters/${letter}/resend`, reply);
      await resendNow();
      await post.arrived;
      post.release();
      const report = await until(REPORT, (x) => !x.hidden, `invalid receipt for ${letter}`);
      assert.equal(report.status, `${LOST}. ${REFRESH} See the error above.`);
      assert.equal(report.focus, 'error');
      assert.equal(await displayedResend(letter), '—');
      assert.deepEqual(await evaluate(RESEND), { result: [], explanation: `${LOST}. ${REFRESH}`, disabled: true });
      await reopen(letter);
      await blocked(letter, `${LOST}. ${REFRESH}`);
    }
    await openLetter('dl040');
    for (const dry_run of [false, true]) {
      post = hold('POST /v1/dead-letters/dl040/resend', { status: 200, body: { ...receipt, dry_run } });
      await resendNow(true);
      await post.arrived;
      post.release();
      const report = await until(REPORT, (x) => !x.hidden, 'invalid dry-run resend receipt');
      assert.match(report.error, /invalid resend receipt/);
      assert.equal((await evaluate(RESEND)).disabled, false);
    }
    const replacedPage = failing('GET /v1/dead-letters?limit=50&after=dl049', 'a dead-letter page another replaced');
    await press(`document.getElementById('deadletters-next')`);
    await replacedPage.arrived;
    const replacingPage = hold('GET /v1/dead-letters?limit=50&after=dl049');
    await press(`document.getElementById('deadletters-next')`);
    await replacingPage.arrived;
    before = await evaluate(REPORT);
    await release(replacedPage, 'after=dl049');
    assert.deepEqual(await evaluate(REPORT), before, 'a dead-letter page another replaced reported its failure');
    assert.equal((await evaluate(READ('deadletter-list'))).busy, 'true', 'the failure of a replaced page ended the busy state of the page in flight');
    await release(replacingPage, 'after=dl049');
    v = await evaluate(READ('deadletter-list'));
    assert.deepEqual({ first: v.rows[0][0], busy: v.busy, status: v.status }, { first: 'dl050', busy: 'false', status: 'Loaded 1 dead letters.' }, 'the latest dead-letter page');

    await openLetter('dl050');
    post = hold('POST /v1/dead-letters/dl050/resend', { status: 200, raw: '{' });
    await resendNow();
    await post.arrived;
    const stale = hold('GET /v1/dead-letters?limit=50&from=dl050');
    await refresh();
    await stale.arrived;
    await release(post, '/dl050/resend');
    await release(stale, 'from=dl050');
    await blocked('dl050', `Resend dead letter dl050 may have been sent. ${REFRESH}`);
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok stale-response');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
