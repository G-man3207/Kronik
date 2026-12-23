#!/usr/bin/env node
'use strict';
/*
 * A refused OIDC callback returns the reviewer to the admin UI (issue 1191).
 * The stand-in answers the callback the way the daemon does: 303 to
 * /ui/?sign_in=refused, with the authorization code and state left behind.
 * The page must say sign-in failed, link to sign-in, and focus that error.
 * The address bar must not keep the code or the state.
 * Run: node scripts/test-ui-oidc-refusal.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { chromeBin, connect, chromeArgs, serveUi } = require('./test-ui-common.cjs');

function driver() {
  return `'use strict';
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(fn, detail) {
  const start = performance.now();
  for (;;) {
    if (fn()) return;
    if (performance.now() - start > 8000) {
      const active = document.activeElement;
      const error = document.getElementById('error');
      throw new Error('timeout: ' + detail + ' url=' + location.href + ' active=' + (active && (active.id || active.tagName)) + ' error=' + (error && error.textContent));
    }
    await sleep(20);
  }
}
async function finish(ok, detail) {
  await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ok, detail, url: location.href }) });
}
async function run() {
  await waitFor(() => {
    const error = document.getElementById('error');
    return error && !error.hidden && document.activeElement === error;
  }, 'focused sign-in error');
  const error = document.getElementById('error');
  const text = error.textContent;
  if (!text.includes('Sign-in failed') || !text.includes('Sign in again') || !text.includes('operator must map it to a live token')) {
    throw new Error('error copy: ' + text);
  }
  const link = error.querySelector('a[href="/v1/auth/login"]');
  if (!link || link.textContent !== 'Sign in with OIDC') throw new Error('sign-in link missing');
  const header = document.getElementById('login-link');
  if (!header || header.hidden) throw new Error('header sign-in link hidden');
  const url = new URL(location.href);
  if (url.pathname !== '/ui' && url.pathname !== '/ui/') throw new Error('path ' + url.pathname);
  if (url.searchParams.has('code') || url.searchParams.has('state') || url.searchParams.has('sign_in')) {
    throw new Error('address bar kept the callback: ' + url.href);
  }
  if (url.href.includes('secret-code') || url.href.includes('secret-state')) throw new Error('secret left in ' + url.href);
  for (const [hash, view] of [
    ['turn/main:12', 'turn/main:12'],
    ['deadletters/main%3A7%3A42', 'deadletters/main:7:42'],
    ['turn/p-012345abcdef%3Ar12.0', 'turn/p-012345abcdef:r12.0'],
    ['turn/f-012345abcdef:0:r3-12.1', 'turn/f-012345abcdef:0:r3-12.1'],
    ['deadletters/main:0', null],
    ['turn/main:18446744073709551616', null],
    ['turn/main:1/extra', null],
    ['turn/main%3A1%23history', null],
    ['turn/user-input:1', null],
  ]) {
    const changed = new Promise((resolve) => window.addEventListener('hashchange', resolve, { once: true }));
    location.hash = hash;
    await changed;
    const expected = '/v1/auth/login' + (view ? '?view=' + encodeURIComponent(view) : '');
    if (header.getAttribute('href') !== expected || document.getElementById('sign-in-again').href !== header.href) {
      throw new Error('unexpected sign-in link for ' + hash + ': ' + header.href);
    }
  }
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

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  let resultDone = null;
  const result = new Promise((resolve) => { resultDone = resolve; });
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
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
    if (req.method === 'GET' && url.pathname === '/v1/auth/callback') {
      if (url.searchParams.get('code') !== 'secret-code' || url.searchParams.get('state') !== 'secret-state') {
        res.writeHead(500);
        res.end('callback query was rewritten');
        return;
      }
      res.writeHead(303, {
        Location: '/ui/?sign_in=refused',
        'Cache-Control': 'no-store',
      });
      res.end();
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/auth/session') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        authenticated: false,
        oidc_enabled: true,
        oidc_reason: null,
        scopes: [],
        principal: null,
        csrf_token: null,
        expires_at_ms: null,
      }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ error: { code: 'NOT_FOUND', message: url.pathname } }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/v1/auth/callback?code=secret-code&state=secret-state`), { stdio: ['ignore', 'ignore', 'pipe'], detached: true });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const page = connect(profile).then(async (connected) => {
    await connected.send('Emulation.setFocusEmulationEnabled', { enabled: true });
    return connected;
  });
  let timer;
  const timed = new Promise((resolve) => { timer = setTimeout(() => resolve({ ok: false, detail: 'chrome timeout' }), 45000); });
  const outcome = await Promise.race([result, timed]);
  clearTimeout(timer);
  try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  const connected = await page.catch(() => null);
  if (connected) connected.close();
  fs.rmSync(profile, { recursive: true, force: true });
  server.close();
  if (!outcome.ok) {
    console.error(outcome.detail || 'failed');
    if (outcome.url) console.error(outcome.url);
    if (stderr) console.error(stderr.slice(-2000));
    process.exit(1);
  }
  console.log('ok oidc-refusal');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
