#!/usr/bin/env node
'use strict';
/*
 * Admin UI approve and the diff it read (issue 1187). The approve form
 * sends the hash of the diff the page rendered, and the page reloads the
 * proposal after a real answer that replaced the diff: a promote that
 * catch-up refuses (APPROVAL_REQUIRED, POLICY_DENIED), or an approval the
 * daemon refused because the proposal's diff is another one's
 * (APPROVAL_DIFF_MISMATCH).
 * The stand-in models the daemon: it answers a proposal with its current
 * hash, and a real promote saves a caught-up diff before it answers
 * APPROVAL_REQUIRED. A second person's promote reaches it from outside this
 * page, which then has no signal at all.
 * A short OIDC session also exercises signing back in from the warning
 * and after a refused approval. Both must fetch the current diff (#1881).
 * Run: node scripts/test-ui-approve-diff.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi, accessible } = require('./test-ui-common.cjs');

const ID = 'p-012345abcdef';
const READ = `b3:${'1'.repeat(64)}`;
const CAUGHT_UP = `b3:${'2'.repeat(64)}`;
const policy = { outcome: 'require_approval', fired: [{ name: 'any-change', action: 'require_approval' }], errors: [] };
const band = { p50: 1, p95: 1, p99: 1 };

let held = READ;
const approvals = [];
const posts = [];
const gets = { proposal: 0, diff: 0 };

function answer(post) {
  const body = post.body;
  const refusal = (status, code, message, hint) => [status, { error: { code, message, hint, docs: `kronik explain ${code}` } }];
  if (post.route === 'promote') {
    if (body.dry_run) {
      return [200, { dry_run: true, deployment: { epoch: 2, lsn: 0, effective_lsn: 0, verified_through_lsn: 5, unverified_inputs: 0, kinds: [] }, policy, warnings: [] }];
    }
    // Catch-up built another diff and saved it before this refusal.
    held = CAUGHT_UP;
    return refusal(403, 'APPROVAL_REQUIRED', `proposal ${ID} needs an approval for this diff (fired: any-change)`, `Review kronik diff show ${ID}, then run kronik approve ${ID} --diff-hash ${held} --reason '...'`);
  }
  assert.equal(post.route, 'approve');
  if (body.diff_hash !== undefined && body.diff_hash !== held) {
    return refusal(409, 'APPROVAL_DIFF_MISMATCH', `the diff of proposal ${ID} changed: the request names ${body.diff_hash}, but the proposal's current diff is ${held}`, 'Read the diff again with `kronik diff show <proposal>`, then `kronik approve <proposal> --diff-hash <hash> --reason \'...\'`.');
  }
  if (!body.dry_run) approvals.push({ diff_hash: body.diff_hash, reason: body.reason });
  return [200, { dry_run: Boolean(body.dry_run), approval: { proposal_id: ID, diff_hash: held, verified_through_lsn: 5, lsn: body.dry_run ? 0 : 7 } }];
}

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  let expires = null;
  let rejectApproval = false;
  let principal = null;
  let scopes = ['read', 'approve', 'promote'];
  let failSessionCheck = false;
  let lastCsrf;
  const logins = [];
  const server = http.createServer((req, res) => {
    if (serveUi(req, res, '')) return;
    const url = new URL(req.url, 'http://127.0.0.1');
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const proposal = () => ({ id: ID, status: 'evaluated', fork: ID, fork_lsn: 1, verified_through_lsn: 5, diff_hash: held, kinds: [], unchanged: [], policy, approvals: [], approval_requests: [] });
    const diff = () => ({
      summary: { root_inputs: 3, changed: true }, base: { fork: ID, from_lsn: 1, to_lsn: 5 }, code: null, options: null, kinds: [], grounding: [], causes: [],
      responses: { changed: 0, unchanged: 0, items: [] }, effects: { added: 0, removed: 0, changed: 0, items: [] },
      state: { isolated: [], continuous: [] }, cumulative: { actors_changed: 0, items: [] },
      errors: { introduced: 0, fixed: 0, new_orphans: 0, outcome_unknown: 0, items: [] },
      resources: { fuel: { prod: band, fork: band }, memory: { prod: band, fork: band }, fuel_p99_change: 0, memory_p99_change: 0 },
      samples: { origins: [], consequences: [], responses_changed: [], effects_changed: [], errors_introduced: [], synthetic: [], preview: [] },
    });
    if (req.method === 'POST') {
      let text = '';
      req.setEncoding('utf8');
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const body = text ? JSON.parse(text) : {};
        // A second person's promote, from a client this page knows nothing of.
        if (url.pathname === '/_fixture/other-promote') {
          held = CAUGHT_UP;
          return reply(200, {});
        }
        if (url.pathname === '/_fixture/reset') {
          held = READ;
          approvals.length = 0;
          posts.length = 0;
          gets.proposal = 0;
          gets.diff = 0;
          return reply(200, {});
        }
        lastCsrf = req.headers['x-kronik-csrf'];
        posts.push({ route: url.pathname.endsWith('/promote') ? 'promote' : 'approve', body });
        if (rejectApproval) return reply(401, { error: { code: 'UNAUTHENTICATED' } });
        const [status, sent] = answer(posts.at(-1));
        reply(status, sent);
      });
      return;
    }
    if (url.pathname === '/v1/auth/login') {
      logins.push(req.url);
      expires = Date.now() + 3600000;
      if (!url.search) {
        res.writeHead(200, { 'Set-Cookie': 'session=renewed; Path=/; HttpOnly', 'Content-Type': 'text/plain' });
        return res.end('Signed in');
      }
      held = CAUGHT_UP;
      res.writeHead(303, { Location: `/ui/#${url.searchParams.get('view')}` });
      return res.end();
    }
    if (url.pathname === '/v1/auth/session') {
      if (failSessionCheck) return reply(503, { error: { code: 'UNAVAILABLE' } });
      const csrf = req.headers.cookie === 'session=renewed' ? 'renewed-csrf' : 'fixture-csrf';
      return reply(200, { authenticated: true, oidc_enabled: true, scopes, principal, csrf_token: csrf, expires_at_ms: expires });
    }
    if (url.pathname === `/v1/proposals/${ID}`) {
      gets.proposal += 1;
      return reply(200, proposal());
    }
    if (url.pathname === `/v1/proposals/${ID}/diff`) {
      gets.diff += 1;
      return reply(200, diff());
    }
    reply(404, { error: { code: 'NOT_FOUND', message: url.pathname } });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#proposals/${ID}`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  async function waitFor(expression, what) {
    let last = 'the page has not loaded';
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      try {
        if (await evaluate(expression)) return;
      } catch (error) {
        // Not loaded yet: the next poll reads the page again.
        last = error.message.slice(0, 80);
      }
    }
    throw new Error(`timeout: ${what}: ${last} ${await evaluate(`document.getElementById('status')?.textContent + ' ' + document.getElementById('error')?.textContent`)}`);
  }
  const fixture = (name) => fetch(`${origin}/_fixture/${name}`, { method: 'POST' }).then((reply) => reply.json());

  // The hash the page shows in the proposal's fields: what its approve sends.
  const SHOWN_HASH = `[...document.querySelectorAll('#proposal-detail dt')].find((dt) => dt.textContent === 'diff hash').nextElementSibling.textContent`;
  // A form's own answer, once nothing is in flight: the refusal, or its
  // result block. Another form's earlier result does not count.
  const settled = (name) => `(() => {
    const view = document.getElementById('view-content');
    const error = document.getElementById('error');
    if (!view || !error || view.getAttribute('aria-busy') !== 'false') return false;
    const status = document.getElementById('status').textContent;
    if (status === 'Working…' || status === 'Loading…') return false;
    const failed = !error.hidden && status.includes('Operation failed');
    return failed || Boolean(document.getElementById('${name}-result')?.textContent);
  })()`;
  const LOADED = `document.getElementById('status')?.textContent === 'Proposals loaded.' && !!document.getElementById('approve-form') && !!document.getElementById('promote-form') && document.getElementById('view-content')?.getAttribute('aria-busy') === 'false'`;

  async function submit(name, { dryRun, reason }) {
    await evaluate(`(() => {
      document.getElementById('${name}-reason').value = ${JSON.stringify(reason)};
      document.getElementById('${name}-dry-run').checked = ${dryRun};
      document.getElementById('${name}-form').requestSubmit();
    })()`);
    await waitFor(settled(name), `${name} ${dryRun ? 'dry run' : 'real'} answer`);
  }
  const errorText = () => evaluate(`(document.getElementById('error')?.hidden ?? true) ? '' : document.getElementById('error').textContent`);
  const status = () => evaluate(`document.getElementById('status')?.textContent ?? ''`);
  const session = () => evaluate(`document.getElementById('session-status')?.textContent ?? ''`);
  async function fresh() {
    await fixture('reset');
    await evaluate(`location.reload()`);
    await waitFor(LOADED, 'the proposal page');
    assert.equal(await evaluate(SHOWN_HASH), READ, 'the page shows the diff it loaded');
  }
  const sent = (route) => posts.filter((post) => post.route === route).map((post) => post.body);

  try {
    await waitFor(LOADED, 'the proposal page');
    assert.equal(await evaluate(SHOWN_HASH), READ);

    async function enter() {
      const key = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 };
      await page.send('Input.dispatchKeyEvent', { type: 'keyDown', ...key, text: '\r' });
      await page.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key });
    }
    const limit = 'é'.repeat(2048);
    for (const [name, label, value, problem] of [
      ['approve', 'Reason for approval', '   ', /blank/],
      ['promote', 'Reason for promotion', limit + 'a', /4096 UTF-8 bytes/],
      ['logout', 'Logout reason', '', /blank/],
    ]) {
      const field = `document.getElementById('${name}-reason')`;
      await evaluate(`${field}.focus()`);
      if (value) await page.send('Input.insertText', { text: value });
      await enter();
      assert.equal(await evaluate('document.activeElement.id'), `${name}-button`);
      await enter();
      assert.equal(await evaluate('document.activeElement.id'), `${name}-reason`);
      assert.deepEqual(await accessible(page.send, field), { role: 'textbox', name: label });
      assert.equal(await evaluate(`${field}.getAttribute('aria-invalid')`), 'true');
      const errorId = await evaluate(`${field}.getAttribute('aria-describedby')`);
      const message = `document.getElementById(${JSON.stringify(errorId)})`;
      assert.ok(await evaluate(`${message}.checkVisibility()`));
      const text = await evaluate(`${message}.innerText`);
      assert.ok(text.includes(label), text);
      assert.match(text, problem);
      assert.equal(await errorText(), '');
      await evaluate(`${field}.select()`);
      await page.send('Input.insertText', { text: limit });
      assert.notEqual(await evaluate(`${field}.getAttribute('aria-invalid')`), 'true');
      assert.equal(await evaluate(`${field}.hasAttribute('aria-describedby') || ${message}.checkVisibility()`), false);
    }
    assert.deepEqual(posts, [], 'invalid reasons must not send a request');
    await evaluate(`document.getElementById('approve-button').click()`);
    await waitFor(settled('approve'), 'approval at the UTF-8 byte limit');
    assert.deepEqual(posts, [{ route: 'approve', body: { reason: limit, dry_run: true, diff_hash: READ } }]);

    // The reviewer's own real promote. Catch-up replaces the diff before the
    // refusal, so the page reloads: it shows the diff the daemon holds now,
    // keeps the session and the refusal, and keeps what was typed.
    await submit('promote', { dryRun: false, reason: 'ship it' });
    let error = await errorText();
    assert.ok(error.includes('APPROVAL_REQUIRED') && error.includes(`kronik approve ${ID} --diff-hash ${CAUGHT_UP}`) && error.includes('docs: kronik explain APPROVAL_REQUIRED'), error);
    assert.equal(await evaluate(SHOWN_HASH), CAUGHT_UP, 'the page still shows the diff read before the promote');
    assert.deepEqual({ ...gets }, { proposal: 2, diff: 2 }, 'the proposal and its diff were not reloaded');
    assert.ok((await session()).startsWith('Authenticated session.'), 'the refusal signed out');
    assert.ok((await status()).includes('Operation failed'), 'the refusal is announced');
    assert.equal(await evaluate(`document.activeElement?.id`), 'error', 'the refusal is not focused');
    assert.equal(await evaluate(`document.getElementById('promote-reason').value`), 'ship it', 'the typed reason was dropped');
    await submit('approve', { dryRun: false, reason: 'reviewed the caught-up diff' });
    assert.equal(sent('approve').at(-1).diff_hash, CAUGHT_UP, 'the approval does not name the diff on screen');
    assert.deepEqual(approvals, [{ diff_hash: CAUGHT_UP, reason: 'reviewed the caught-up diff' }]);
    assert.equal(await status(), 'Approve proposal completed.');

    // Two people. Another client's real promote replaces the diff; this page
    // has no signal and still shows the diff it read. An approval from it
    // names that diff, is refused, records nothing, and reloads the proposal.
    await fresh();
    await fixture('other-promote');
    assert.equal(await evaluate(SHOWN_HASH), READ, 'the page learned of the other promote');
    await submit('approve', { dryRun: false, reason: 'reviewed the diff I read' });
    error = await errorText();
    assert.ok(error.includes('APPROVAL_DIFF_MISMATCH') && error.includes('changed') && error.includes(READ) && error.includes(CAUGHT_UP), error);
    assert.ok(error.includes('docs: kronik explain APPROVAL_DIFF_MISMATCH'), error);
    assert.equal(sent('approve').at(-1).diff_hash, READ, 'the approval does not name the diff the page rendered');
    assert.deepEqual(approvals, [], 'a refused approval was recorded');
    assert.equal(await evaluate(SHOWN_HASH), CAUGHT_UP, 'the page did not reload to the current diff');
    assert.ok((await session()).startsWith('Authenticated session.'), 'the refusal signed out');
    assert.equal(await evaluate(`document.getElementById('approve-reason').value`), 'reviewed the diff I read', 'the typed reason was dropped');
    await submit('approve', { dryRun: false, reason: 'reviewed the current diff' });
    assert.equal(sent('approve').at(-1).diff_hash, CAUGHT_UP);
    assert.deepEqual(approvals, [{ diff_hash: CAUGHT_UP, reason: 'reviewed the current diff' }]);

    // A dry run is refused the same way and records nothing; it changes
    // nothing, so the page stays as it is.
    await fresh();
    await fixture('other-promote');
    await submit('approve', { dryRun: true, reason: 'would this approve' });
    error = await errorText();
    assert.ok(error.includes('APPROVAL_DIFF_MISMATCH'), error);
    assert.deepEqual(approvals, []);
    assert.deepEqual({ ...gets }, { proposal: 1, diff: 1 }, 'a dry run reloaded the page');
    assert.equal(await evaluate(SHOWN_HASH), READ);
    assert.equal(sent('approve').at(-1).dry_run, true);

    // The warning is announced while the session is still live. The user
    // chooses whether to leave; reauthentication never replays an action.
    expires = Date.now() + 60000;
    await fresh();
    await waitFor(`document.getElementById('session-status').textContent.includes('Expires:')`, 'short session');
    const alert = `document.querySelector('#session-warning [role="alert"]')`;
    const again = `document.querySelector('#session-warning a')`;
    assert.match(await evaluate(`${alert}?.innerText || ''`), /session expires/i);
    assert.equal(await evaluate(`${again}.innerText`), 'Sign in again');
    assert.ok(Date.now() < expires, 'warning came too late');
    await evaluate(`document.getElementById('approve-reason').value = 'unsent';
      document.getElementById('approve-dry-run').checked = false;
      ${again}.click()`);
    await waitFor(`${LOADED} && ${SHOWN_HASH} === '${CAUGHT_UP}'`, 'current diff after sign-in');
    const login = `/v1/auth/login?view=proposals%2F${ID}`;
    assert.deepEqual(logins, [login]);
    assert.equal(await evaluate('location.hash'), `#proposals/${ID}`);
    assert.equal(await evaluate(`${alert}.textContent`), '', 'old warning survived sign-in');
    assert.equal(await evaluate(`document.getElementById('approve-reason').value`), '');
    assert.equal(await evaluate(`document.getElementById('approve-dry-run').checked`), true);
    assert.deepEqual(posts, []);

    // A reviewer who missed the warning gets the same route via the header.
    // The 401 still clears all displayed data and reasons (ADR 0104).
    // Resume a background tab inside the warning window. No reason or
    // keyboard focus should be lost until the server actually refuses it.
    await evaluate(`const reason = document.getElementById('promote-reason');
      reason.focus(); reason.value = 'not saved';
      Date.now = () => ${expires - 60000};
      document.dispatchEvent(new Event('visibilitychange'))`);
    assert.match(await evaluate(`${alert}.innerText`), /session expires/i);
    assert.equal(await evaluate('document.activeElement.id'), 'promote-reason');
    assert.equal(await evaluate('document.activeElement.value'), 'not saved');
    rejectApproval = true;
    await evaluate(`document.getElementById('approve-reason').value = 'refused';
      document.getElementById('approve-dry-run').checked = false;
      document.getElementById('approve-form').requestSubmit()`);
    await waitFor(`document.getElementById('error').textContent.includes('UNAUTHENTICATED')`, 'expired session');
    assert.equal(await evaluate(`document.getElementById('view-content').childElementCount`), 0);
    assert.equal(await evaluate(`${again}.hidden`), true, 'warning survived a 401');
    await evaluate(`document.getElementById('login-link').click()`);
    await waitFor(LOADED, 'proposal after 401 and sign-in');
    assert.deepEqual(logins, [login, login]);
    assert.deepEqual({ ...gets }, { proposal: 3, diff: 3 });
    assert.equal(posts.length, 1, 'retried the refused approval');

    rejectApproval = false;
    principal = 'oidc:reviewer';
    const extend = `document.getElementById('extend-session')`;
    const resume = `document.getElementById('resume-session')`;
    async function startRenewal() {
      expires = Date.now() + 60000;
      await fresh();
      await waitFor(`${extend}?.checkVisibility()`, 'extend session before expiry');
      assert.deepEqual(await accessible(page.send, extend), { role: 'button', name: 'Extend session (new tab)' });
      await evaluate(`document.getElementById('logout-reason').value = 'still working';
        document.getElementById('approve-reason').focus()`);
      await page.send('Input.insertText', { text: 'review in progress' });
      await evaluate(`document.activeElement.setSelectionRange(3, 7); ${extend}.focus()`);
      await enter();
      await waitFor(`document.cookie === '' && document.activeElement === ${resume}`, 'resume control focused');
      const start = Date.now();
      let popup;
      while (!popup && Date.now() - start < 8000) {
        const { targetInfos } = await page.send('Target.getTargets');
        popup = targetInfos.find((target) => target.url === origin + '/v1/auth/login');
        if (!popup) await sleep(20);
      }
      assert.ok(popup, 'login opened separately, without the draft or view in the URL');
      await page.send('Target.closeTarget', { targetId: popup.targetId });
      await page.send('Page.bringToFront');
    }
    await startRenewal();
    failSessionCheck = true;
    await enter();
    await waitFor(`document.getElementById('renewal-status').textContent.includes('UNAVAILABLE')`, 'retryable check');
    failSessionCheck = false;
    await enter();
    await waitFor(`document.activeElement.id === 'approve-reason'`, 'focus returned to the draft');
    assert.deepEqual(await evaluate(`[document.activeElement.value, document.activeElement.selectionStart, document.activeElement.selectionEnd]`), ['review in progress', 3, 7]);
    assert.equal(await evaluate(`document.getElementById('logout-reason').value`), 'still working');
    assert.equal(await evaluate(`${alert}.textContent`), '');
    assert.equal(await evaluate('location.hash'), `#proposals/${ID}`);
    assert.equal(await evaluate(SHOWN_HASH), READ);
    assert.deepEqual(gets, { proposal: 1, diff: 1 });
    assert.deepEqual(posts, []);
    await enter();
    await enter();
    await waitFor(settled('approve'), 'explicit dry run with the new session');
    assert.equal(lastCsrf, 'renewed-csrf');
    assert.deepEqual(sent('approve'), [{ reason: 'review in progress', dry_run: true, diff_hash: READ }]);

    for (const change of ['account', 'scopes']) {
      await startRenewal();
      if (change === 'account') principal = 'oidc:another-reviewer';
      else scopes = ['read'];
      await enter();
      await waitFor(`document.activeElement.id === 'error'`, `changed ${change}`);
      assert.equal(await evaluate(`document.getElementById('view-content').childElementCount`), 0);
      assert.equal(await evaluate(`document.getElementById('logout-reason').value`), '');
      assert.deepEqual(posts, []);
    }
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok approve-diff');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
