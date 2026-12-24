#!/usr/bin/env node
'use strict';
/*
 * Admin UI session check for a non-auth first load (issue 167), a
 * policy 403 on promote (issue 190), a real promote that is not
 * Enter in the reason field (issue 191), and a real promote that
 * outlives Refresh or a view change (issue 250). Approve and resend
 * use the same mutation submit. A running or failed proposal offers
 * neither approve nor promote (issue 1624). A connection that closes
 * while a real approve or promote is pending says it may have been
 * sent, on the page and after Refresh, and a dry run keeps its retry
 * (issue 1909).
 * Run: node scripts/test-ui-session-retry.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { chromeBin, connect, chromeArgs, serveUi, axeViolations } = require('./test-ui-common.cjs');
const TOKEN = 'fixture-bearer';
const KEPT = 'kept-secret';
const PRINCIPAL = 'fixture-operator';
let activeProfile = '';

async function withPage(profile, fn) {
  const page = await connect(profile);
  try {
    return await fn(page.send);
  } finally {
    page.close();
  }
}


function session(authenticated) {
  return {
    authenticated,
    oidc_enabled: false,
    scopes: authenticated ? ['read', 'approve', 'promote'] : [],
    principal: authenticated ? PRINCIPAL : null,
    csrf_token: authenticated ? 'fixture-csrf' : null,
    expires_at_ms: null,
  };
}
function fail(status, code, message, hint, docs) {
  const error = { code, message };
  if (hint) error.hint = hint;
  if (docs) error.docs = docs;
  return { status, body: { error } };
}
function invalid(status) {
  return { status, raw: 'not-json' };
}
const drop = { drop: true };
const okSession = () => ({ status: 200, body: session(true) });
const oidcSession = () => ({ status: 200, body: { ...session(true), oidc_enabled: true } });
const anonSession = () => ({ status: 200, body: session(false) });
const okActors = () => ({ status: 200, body: { actors: [], next: null } });
const unavailable = () => fail(500, 'UNAVAILABLE', 'Synthetic load failure.');
const denied = () => fail(401, 'UNAUTHENTICATED', 'Synthetic auth failure.');
const forbidden = () => fail(403, 'SCOPE_MISSING', 'Synthetic scope failure.');
function policy(code) {
  return fail(403, code, 'The change was refused.', 'Read the diff.', `kronik explain ${code}`);
}
function proposal(status, id = 'p-1') {
  return {
    status: 200,
    body: {
      id, status, fork: 'f-1', fork_lsn: 1, verified_through_lsn: 1,
      diff_hash: 'abc', kinds: [], unchanged: false, approvals: [], approval_requests: [],
      policy: status === 'running' || status === 'failed' ? null : { outcome: 'require_approval', fired: [], errors: [] },
      error: status === 'failed' ? 'Synthetic replay failure.' : undefined,
    },
  };
}
function okProposal() {
  return proposal('evaluated');
}
function okDiff() {
  const band = { p50: 0, p95: 0, p99: 0 };
  const percentiles = { prod: band, fork: band };
  return {
    status: 200,
    body: {
      summary: {},
      base: null,
      code: null,
      options: null,
      grounding: [],
      responses: { changed: 0, unchanged: 0, items: [] },
      effects: { added: 0, removed: 0, changed: 0, items: [] },
      state: { isolated: [], continuous: [] },
      cumulative: { actors_changed: 0, items: [] },
      causes: [],
      errors: { introduced: 0, fixed: 0, new_orphans: 0, outcome_unknown: 0, items: [] },
      resources: { fuel: percentiles, memory: percentiles, fuel_p99_change: 0, memory_p99_change: 0 },
      samples: {},
    },
  };
}

const invalidPromotion = {
  recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'invalid',
  form: 'promote', label: 'Promote proposal', view: 'this proposal', session: okSession, proposal: okProposal,
};
const invalidApproval = { ...invalidPromotion, form: 'approve', label: 'Approve proposal' };
const approval = { proposal_id: 'p-1', diff_hash: 'abc', verified_through_lsn: 1, lsn: 2 };
const failedRefresh = {
  recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'during', leave: 'failed-refresh',
  session: okSession, proposal: (n) => n === 2 ? unavailable() : okProposal(),
  promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 2, lsn: 3 } } }),
};

// reply(n, headers) -> HTTP reply. n is 1-based for that path.
const cases = [
  { name: 'startup-actors-500', recipe: 'keep-load', session: () => okSession(), actors: (n) => n === 1 ? unavailable() : okActors() },
  { name: 'startup-actors-invalid-json', recipe: 'keep-load', session: () => okSession(), actors: (n) => n === 1 ? invalid(200) : okActors() },
  { name: 'startup-actors-network', recipe: 'keep-load', network: 'actors', session: () => okSession(), actors: () => okActors() },
  { name: 'startup-session-500', recipe: 'keep-session', session: (n) => n === 1 ? unavailable() : okSession(), actors: () => okActors() },
  { name: 'startup-session-invalid-json', recipe: 'keep-session', session: (n) => n === 1 ? invalid(200) : okSession(), actors: () => okActors() },
  { name: 'startup-session-network', recipe: 'keep-session', network: 'session', session: () => okSession(), actors: () => okActors() },
  { name: 'startup-session-navigate', recipe: 'keep-session', session: (n) => n === 1 ? unavailable() : oidcSession() },
  { name: 'startup-session-moved', recipe: 'keep-session', session: (n) => n === 1 ? unavailable() : okSession(), actors: okActors },
  { name: 'startup-actors-401', recipe: 'clear-load', session: () => okSession(), actors: () => invalid(401) },
  { name: 'startup-actors-403', recipe: 'clear-load', session: () => okSession(), actors: () => forbidden() },
  { name: 'bearer-session-500', recipe: 'keep-connect', session: (n) => n === 1 ? anonSession() : n === 2 ? unavailable() : okSession(), actors: () => okActors() },
  { name: 'bearer-session-invalid-json', recipe: 'keep-connect', session: (n) => n === 1 ? anonSession() : n === 2 ? invalid(200) : okSession(), actors: () => okActors() },
  { name: 'bearer-session-network', recipe: 'keep-connect', network: 'session-after-1', session: (n) => n === 1 ? anonSession() : okSession(), actors: () => okActors() },
  { name: 'oidc-bearer-500', recipe: 'keep-oidc', session: (n) => n === 2 ? unavailable() : oidcSession(), actors: okActors },
  { name: 'oidc-bearer-invalid-json', recipe: 'keep-oidc', session: (n) => n === 2 ? invalid(200) : oidcSession(), actors: okActors },
  { name: 'oidc-bearer-invalid-session', recipe: 'keep-oidc', session: (n) => n === 2 ? { status: 200, body: { authenticated: true } } : oidcSession(), actors: okActors },
  { name: 'oidc-bearer-network', recipe: 'keep-oidc', network: 'session-after-1', session: oidcSession, actors: okActors },
  { name: 'oidc-bearer-401', recipe: 'clear-oidc', session: (n) => n === 1 ? oidcSession() : denied(), actors: okActors },
  { name: 'oidc-bearer-unreadable-401', recipe: 'clear-oidc', session: (n) => n === 1 ? oidcSession() : invalid(401), actors: okActors },
  { name: 'oidc-bearer-unreadable-403', recipe: 'clear-oidc', session: (n) => n === 1 ? oidcSession() : invalid(403), actors: okActors },
  { name: 'oidc-bearer-scope-missing', recipe: 'clear-oidc', session: (n) => n === 1 ? oidcSession() : forbidden(), actors: okActors },
  { name: 'bearer-actors-500', recipe: 'keep-bearer-load', session: (n) => n === 1 ? anonSession() : okSession(), actors: (n) => n === 1 ? unavailable() : okActors() },
  { name: 'bearer-success', recipe: 'connect-ok', session: (n) => n === 1 ? anonSession() : okSession(), actors: () => okActors() },
  { name: 'token-held', recipe: 'held-auth', session: (n) => n === 1 ? anonSession() : n < 4 ? unavailable() : okSession(), actors: okActors },
  { name: 'logout-held', recipe: 'held-auth', session: (n) => n === 1 ? oidcSession() : anonSession(), actors: okActors, logout: (n) => n === 1 ? unavailable() : { status: 200, body: { dry_run: n < 4 } } },
  { name: 'bearer-bad-character', recipe: 'correct-token', session: () => okSession(), actors: () => okActors() },
  { name: 'bearer-401', recipe: 'clear-connect', session: (n) => n === 1 ? anonSession() : denied(), actors: () => okActors() },
  { name: 'bearer-403', recipe: 'clear-connect', session: (n) => n === 1 ? anonSession() : invalid(403), actors: () => okActors() },
  { name: 'promote-approval-required', recipe: 'keep-policy', hash: '#proposals/p-1', code: 'APPROVAL_REQUIRED', session: () => okSession(), proposal: () => okProposal(), promote: () => policy('APPROVAL_REQUIRED') },
  { name: 'promote-policy-denied', recipe: 'keep-policy', hash: '#proposals/p-1', code: 'POLICY_DENIED', session: () => okSession(), proposal: () => okProposal(), promote: () => policy('POLICY_DENIED') },
  { name: 'promote-other-403', recipe: 'keep-policy', hash: '#proposals/p-1', code: 'CAPABILITY_NOT_GRANTED', session: () => okSession(), proposal: () => okProposal(), promote: () => policy('CAPABILITY_NOT_GRANTED') },
  { name: 'promote-unauthenticated', recipe: 'clear-policy', hash: '#proposals/p-1', code: 'UNAUTHENTICATED', session: () => okSession(), proposal: () => okProposal(), promote: () => fail(401, 'UNAUTHENTICATED', 'No valid token.', 'Send a token.') },
  { name: 'promote-scope-missing', recipe: 'clear-policy', hash: '#proposals/p-1', code: 'SCOPE_MISSING', session: () => okSession(), proposal: () => okProposal(), promote: () => fail(403, 'SCOPE_MISSING', 'Missing scope.', 'Use another token.') },
  { name: 'promote-bearer-approval', recipe: 'keep-policy-bearer', hash: '#proposals/p-1', code: 'APPROVAL_REQUIRED', session: (n) => n === 1 ? anonSession() : okSession(), proposal: () => okProposal(), promote: () => policy('APPROVAL_REQUIRED') },
  { name: 'forms-hidden-running', recipe: 'hide-forms', hash: '#proposals/p-1', session: () => okSession(), proposal: () => proposal('running') },
  { name: 'forms-hidden-failed', recipe: 'hide-forms', hash: '#proposals/p-1', session: () => okSession(), proposal: () => proposal('failed') },
  { name: 'promote-enter-reason', recipe: 'enter-promote', hash: '#proposals/p-1', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: true } }) },
  { name: 'promote-real-control', recipe: 'real-promote', hash: '#proposals/p-1', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, raw: '{"dry_run":false,"deployment":{"epoch":2,"lsn":18446744073709551615}}' }) },
  { name: 'promote-dry-held', recipe: 'held-mutation', hash: '#proposals/p-1', hold: true, outcome: 'dry', dry: true, session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: true, deployment: { epoch: 2, lsn: 0 } } }) },
  { name: 'promote-real-held', recipe: 'held-mutation', hash: '#proposals/p-1', hold: true, outcome: 'completed', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 2, lsn: 3 } } }) },
  { name: 'promote-refresh-completed', recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'during', outcome: 'completed', leave: 'refresh', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 2, lsn: 3 } } }) },
  { name: 'promote-refresh-invalid-receipt', recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'during', outcome: 'invalid', leave: 'refresh', session: okSession, proposal: okProposal, promote: () => ({ status: 200, body: { dry_run: false } }) },
  { name: 'promote-hash-failed', recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'after', outcome: 'failed', leave: 'hash', session: () => okSession(), proposal: () => okProposal(), actors: () => okActors(), promote: () => fail(500, 'UNAVAILABLE', 'Synthetic promote failure.') },
  { name: 'promote-refresh-lost', recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'during', outcome: 'lost', leave: 'refresh', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: false } }) },
  ...['approve', 'promote'].flatMap((form) => {
    const change = {
      recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'after', leave: 'another-proposal',
      form, session: okSession, proposal: okProposal,
    };
    const receipt = form === 'approve' ? { approval } : { deployment: { epoch: 2, lsn: 3 } };
    const refusal = form === 'approve' ? fail(409, 'APPROVAL_DIFF_MISMATCH', 'The diff changed.') : policy('POLICY_DENIED');
    return [
      { ...change, name: `${form}-away-completed`, outcome: 'completed', promote: () => ({ status: 200, body: { dry_run: false, ...receipt } }) },
      { ...change, name: `${form}-away-refused`, outcome: 'failed', code: refusal.body.error.code, promote: () => refusal },
      { ...change, name: `${form}-away-unreadable`, outcome: 'unreadable', promote: () => invalid(200) },
    ];
  }),
  { ...failedRefresh, name: 'promote-completed-refresh-fails', outcome: 'completed' },
  { ...failedRefresh, name: 'promote-refused-refresh-fails', outcome: 'failed', promote: () => policy('POLICY_DENIED') },
  { ...failedRefresh, name: 'promote-lost-refresh-fails', outcome: 'lost' },
  { ...failedRefresh, name: 'promote-lost-after-refresh-fails', outcome: 'lost', settle: 'after' },
  { name: 'promote-dry-refresh', recipe: 'refresh-mutation', hash: '#proposals/p-1', hold: true, settle: 'after', outcome: 'dry', leave: 'refresh', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: true } }) },
  { name: 'promote-real-failed', recipe: 'real-failed', hash: '#proposals/p-1', code: 'UNAVAILABLE', session: () => okSession(), proposal: () => okProposal(), promote: () => fail(500, 'UNAVAILABLE', 'Synthetic real failure.') },
  { name: 'promote-real-stale', recipe: 'real-failed', hash: '#proposals/p-1', code: 'PROPOSAL_STALE', session: () => okSession(), proposal: (n) => n === 1 ? okProposal() : proposal('stale'), promote: () => fail(409, 'PROPOSAL_STALE', 'The deployed code changed.') },
  { ...invalidPromotion, name: 'promote-no-content', promote: () => ({ status: 204, raw: '' }) },
  { ...invalidPromotion, name: 'promote-empty-receipt', promote: () => ({ status: 200, body: {} }) },
  { ...invalidPromotion, name: 'promote-dry-receipt', promote: () => ({ status: 200, body: { dry_run: true, deployment: { epoch: 2, lsn: 3 } } }) },
  { ...invalidPromotion, name: 'promote-missing-mode', promote: () => ({ status: 200, body: { deployment: { epoch: 2, lsn: 3 } } }) },
  { ...invalidPromotion, name: 'promote-zero-epoch', promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 0, lsn: 3 } } }) },
  { ...invalidPromotion, name: 'promote-zero-lsn', promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 2, lsn: 0 } } }) },
  { ...invalidPromotion, name: 'promote-string-lsn', promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 2, lsn: '3' } } }) },
  { ...invalidPromotion, name: 'promote-fractional-epoch', promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 1.5, lsn: 3 } } }) },
  { ...invalidPromotion, name: 'promote-overflow-lsn', promote: () => ({ status: 200, raw: '{"dry_run":false,"deployment":{"epoch":2,"lsn":18446744073709551616}}' }) },
  { ...invalidPromotion, name: 'promote-dry-real-receipt', dry: true, promote: () => ({ status: 200, body: { dry_run: false, deployment: { epoch: 2, lsn: 3 } } }) },
  { ...invalidApproval, name: 'approve-no-content', promote: () => ({ status: 204, raw: '' }) },
  { ...invalidApproval, name: 'approve-empty-receipt', promote: () => ({ status: 200, body: {} }) },
  { ...invalidApproval, name: 'approve-dry-receipt', promote: () => ({ status: 200, body: { dry_run: true, approval } }) },
  { ...invalidApproval, name: 'approve-dry-real-receipt', dry: true, promote: () => ({ status: 200, body: { dry_run: false, approval } }) },
  ...Object.entries({ proposal_id: 'p-2', diff_hash: 'def', verified_through_lsn: 3, lsn: 0 }).map(([field, value]) => ({
    ...invalidApproval, name: `approve-wrong-${field}`, promote: () => ({ status: 200, body: { dry_run: false, approval: { ...approval, [field]: value } } }),
  })),
  { ...invalidApproval, name: 'approve-overflow-lsn', promote: () => ({ status: 200, raw: '{"dry_run":false,"approval":{"proposal_id":"p-1","diff_hash":"abc","verified_through_lsn":1,"lsn":18446744073709551616}}' }) },
  { name: 'promote-unreadable-answer', recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'unreadable', form: 'promote', label: 'Promote proposal', view: 'this proposal', session: () => okSession(), proposal: () => okProposal(), promote: () => invalid(200) },
  { name: 'approve-unreadable-answer', recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'unreadable', form: 'approve', label: 'Approve proposal', view: 'this proposal', session: () => okSession(), proposal: () => okProposal(), promote: () => invalid(200) },
  { name: 'promote-dry-unreadable-answer', recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'unreadable', form: 'promote', dry: true, session: () => okSession(), proposal: () => okProposal(), promote: () => invalid(200) },
  // The connection closes after the request left the browser and before any
  // answer: the server may have made the change. `form` is the form submitted;
  // `dry` leaves its dry run on, which changes nothing and keeps its retry.
  { name: 'promote-lost-answer', recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'lost', form: 'promote', label: 'Promote proposal', view: 'this proposal', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: false } }) },
  { name: 'approve-lost-answer', recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'lost', form: 'approve', label: 'Approve proposal', view: 'this proposal', session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: false } }) },
  { name: 'promote-dry-lost-answer', recipe: 'lost-answer', hash: '#proposals/p-1', hold: true, outcome: 'lost', form: 'promote', dry: true, session: () => okSession(), proposal: () => okProposal(), promote: () => ({ status: 200, body: { dry_run: true } }) },
];

function driver() {
  return `'use strict';
const CASE = new URLSearchParams(location.search).get('case');
const TOKEN = ${JSON.stringify(TOKEN)};
const KEPT = ${JSON.stringify(KEPT)};
const PRINCIPAL = ${JSON.stringify(PRINCIPAL)};
const recipe = ${JSON.stringify(Object.fromEntries(cases.map((item) => [item.name, item.recipe])))}[CASE];
const expected = ${JSON.stringify(Object.fromEntries(cases.filter((item) => item.code).map((item) => [item.name, item.code])))}[CASE];
const detail = ${JSON.stringify(Object.fromEntries(cases.filter((item) => item.outcome).map((item) => [item.name, { outcome: item.outcome, settle: item.settle || '', leave: item.leave || 'refresh', form: item.form, label: item.label, view: item.view, dry: Boolean(item.dry) }])))}[CASE] || {};
const status = () => document.getElementById('session-status').textContent;
const errorBox = () => document.getElementById('error');
const field = () => document.getElementById('bearer-token');
const refresh = () => document.getElementById('refresh-button');
const signedOut = () => status().includes('Not signed in');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function held(key) {
  const start = performance.now();
  for (;;) {
    const reply = await fetch('/held');
    const body = await reply.json();
    if (body[key]) return;
    if (performance.now() - start > 8000) throw new Error('timeout held ' + key);
    await sleep(20);
  }
}
async function waitFor(fn, detail) {
  const start = performance.now();
  for (;;) {
    if (fn()) return;
    if (performance.now() - start > 8000) throw new Error('timeout: ' + detail + ' status=' + status() + ' error=' + errorBox().textContent);
    await sleep(20);
  }
}
function assert(value, detail) {
  if (!value) throw new Error(detail + ' status=' + status() + ' field=' + field().value + ' refresh=' + Boolean(refresh()) + ' view=' + document.getElementById('view-content').childElementCount);
}
async function shownError() {
  await waitFor(() => !errorBox().hidden && errorBox().textContent.length > 0, 'error');
}
async function loaded() {
  await waitFor(() => document.getElementById('status').textContent.includes('History loaded.'), 'loaded');
}
function submit(value) {
  document.getElementById('token-alternative').open = true;
  if (value !== undefined) field().value = value;
  document.getElementById('token-form').requestSubmit();
}
async function finish(ok, detail) {
  await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
    ok, detail, case: CASE, status: status(), field: field().value, refresh: Boolean(refresh()),
    view: document.getElementById('view-content').childElementCount, page: document.getElementById('status').textContent,
    loads: performance.getEntriesByType('navigation').length,
  }) });
}
async function release() { await fetch('/release', { method: 'POST' }); }
// What the page says of a real mutation whose connection closed before its
// answer (issue 1909), or whose 200 answer could not be read (issue 1939): it
// may have been sent, the view to refresh is named, and nothing says the
// request was not sent or to try again.
function assertLost(label, view) {
  const page = document.getElementById('status').textContent;
  const error = errorBox().textContent;
  assert(page.includes(label + ' may have been sent.') && error.includes(label + ' may have been sent'), 'does not say it may have been sent: ' + page + ' / ' + error);
  assert(page.includes(view) && error.includes(view), 'the view to refresh is not named: ' + page + ' / ' + error);
  for (const phrase of ['was not sent', 'try again', 'could not be reached', 'Check the connection']) {
    assert(!page.includes(phrase) && !error.includes(phrase), 'said "' + phrase + '": ' + page + ' / ' + error);
  }
}
// A mutation in flight, dry run or real, says so on the status line and
// marks its result busy until it ends (issue 2074).
function assertPending(result) {
  const page = document.getElementById('status').textContent;
  assert(page === 'Working…', 'pending status: ' + page);
  assert(result.getAttribute('aria-busy') === 'true', 'pending result not busy');
}
// axe-core's WCAG 2.2 AA rules on the page as it is now.
async function accessible() {
  const reply = await fetch('/axe', { method: 'POST' });
  const text = await reply.text();
  assert(reply.ok, 'axe did not run: ' + text);
  assert(text === '[]', 'WCAG violations: ' + text);
}
async function run() {
  if (!recipe) throw new Error('unknown case');
  const checkMutation = recipe === 'lost-answer' || recipe === 'refresh-mutation';
  const posts = [];
  if (checkMutation || recipe === 'enter-promote') {
    const send = window.fetch;
    window.fetch = (input, init) => {
      const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
      if (method.toUpperCase() === 'POST') {
        const url = new URL(input instanceof Request ? input.url : input, location.href);
        if (url.pathname.startsWith('/v1/')) posts.push(url.href);
      }
      return send(input, init);
    };
  }
  if (CASE.startsWith('startup') || recipe === 'keep-policy' || recipe === 'clear-policy') field().value = KEPT;
  if (recipe === 'keep-load') {
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    await shownError();
    assert(!signedOut() && status().includes('OIDC: ' + PRINCIPAL), 'session cleared');
    assert(field().value === KEPT, 'password field changed');
    assert(refresh() && document.getElementById('view-content').childElementCount > 0, 'retry missing');
    await release();
    refresh().click();
    await loaded();
    assert(!signedOut() && status().includes('OIDC: ' + PRINCIPAL), 'retry signed out');
    assert(field().value === KEPT, 'retry changed password field');
  } else if (recipe === 'keep-session') {
    await shownError();
    const login = document.getElementById('login-link');
    const heading = document.getElementById('view-title');
    const navigate = CASE === 'startup-session-navigate';
    const moved = CASE === 'startup-session-moved';
    const elsewhere = document.getElementById('nav-history');
    if (navigate) {
      document.getElementById('nav-turn').click();
      await waitFor(() => heading.textContent === 'Turn & causal tree' && document.activeElement === heading, 'turn navigation');
      assert(login.getAttribute('href') === '/v1/auth/login?view=turn', 'sign-in lost the selected view');
      await accessible();
    }
    assert(status().includes('Session check failed') && !signedOut() && !login.hidden, 'missing session recovery');
    assert(field().value === KEPT, 'password field changed');
    const retry = document.getElementById('session-retry');
    retry.focus();
    assert(document.activeElement === retry, 'retry unreachable');
    if (!moved) await release();
    const pressed = await fetch('/press-enter?submit', { method: 'POST' });
    assert(pressed.ok, 'press-enter failed');
    if (moved) {
      await held('auth');
      assert(retry.disabled && document.activeElement !== document.body, 'lost focus during retry');
      elsewhere.focus();
      await release();
    }
    if (navigate) await waitFor(() => document.getElementById('status').textContent === 'Turn & causal tree loaded.', 'selected view loaded');
    else await loaded();
    assert(document.activeElement === (moved ? elsewhere : heading), 'wrong focus after session retry');
    assert(retry.form.hidden && errorBox().hidden && login.hidden === !navigate, 'stale recovery controls');
    assert(status().includes('OIDC: ' + PRINCIPAL) && field().value === KEPT, 'retry did not keep the session');
  } else if (recipe === 'clear-load') {
    await waitFor(() => signedOut(), 'still signed in');
    await shownError();
    assert(field().value === '' && !refresh() && document.getElementById('view-content').childElementCount === 0, 'auth failure did not clear');
  } else if (recipe === 'keep-connect') {
    await waitFor(() => signedOut(), 'initial');
    submit(TOKEN);
    await shownError();
    assert(field().value === TOKEN, 'typed token dropped');
    await release();
    submit();
    await waitFor(() => status().includes('Bearer token'), 'retry');
    await loaded();
    assert(!signedOut(), 'retry signed out');
  } else if (recipe === 'keep-oidc') {
    await loaded();
    const original = status();
    const kind = document.getElementById('actor-kind');
    const logout = document.getElementById('logout-reason');
    const alternative = document.getElementById('token-alternative');
    assert(original.startsWith('OIDC: ' + PRINCIPAL), 'missing initial OIDC session');
    kind.value = 'billing';
    logout.value = 'End review';
    alternative.open = true;
    const focused = CASE === 'oidc-bearer-500' ? document.getElementById('token-connect') : field();
    focused.focus();
    submit(TOKEN);
    await shownError();
    assert(status() === original && !logout.form.hidden && logout.value === 'End review', 'lost OIDC session or logout form');
    assert(kind.isConnected && kind.value === 'billing' && refresh(), 'view replaced');
    assert(document.activeElement === (focused === field() ? field() : errorBox()), 'wrong focus after failed verification');
    assert(alternative.open && field().value === TOKEN, 'lost typed token');
    await release();
    refresh().click();
    await loaded();
    assert(status() === original && field().value === TOKEN, 'refresh lost the session or typed token');
    submit();
    await waitFor(() => status().startsWith('Bearer token'), 'verified retry');
    await loaded();
    assert(!alternative.open && !field().value && !logout.value && errorBox().hidden, 'retry left the old form or error');
  } else if (recipe === 'keep-bearer-load') {
    await waitFor(() => signedOut(), 'initial');
    submit(TOKEN);
    await waitFor(() => status().includes('Bearer token'), 'bearer');
    await shownError();
    assert(!signedOut() && field().value === TOKEN && refresh(), 'connect load cleared auth');
    await release();
    refresh().click();
    await loaded();
    assert(status().includes('Bearer token') && field().value === TOKEN, 'refresh dropped the bearer');
  } else if (recipe === 'connect-ok') {
    await waitFor(() => signedOut(), 'initial');
    submit(TOKEN);
    await waitFor(() => status().includes('Bearer token'), 'bearer');
    await loaded();
    assert(field().value === '' && !signedOut() && refresh(), 'successful connect kept the typed token');
  } else if (recipe === 'held-auth') {
    const connect = CASE === 'token-held';
    const button = document.getElementById(connect ? 'token-connect' : 'logout-button');
    const page = document.getElementById('status');
    const pending = connect ? 'Checking token…' : 'Signing out…';
    const dry = document.getElementById('logout-dry-run');
    const elsewhere = document.getElementById('nav-history');
    if (connect) {
      await waitFor(signedOut, 'initial');
      document.getElementById('token-alternative').open = true;
      field().value = TOKEN;
    } else {
      await loaded();
      document.getElementById('logout-reason').value = 'End review';
    }
    async function attempt(target, message) {
      let announcements = 0;
      const observer = new MutationObserver((changes) => {
        for (const change of changes) {
          for (const node of change.addedNodes) if (node.textContent === pending) announcements++;
        }
      });
      observer.observe(page, { childList: true });
      button.focus();
      const pressed = await fetch('/press-enter?submit', { method: 'POST' });
      assert(pressed.ok, 'press-enter failed');
      await held('auth');
      assert(button.disabled && button.form.getAttribute('aria-busy') === 'true', 'auth form not busy');
      assert(page.textContent === pending && errorBox().hidden, 'wrong pending status: ' + page.textContent);
      assert(document.activeElement !== document.body, 'lost focus while pending');
      if (target === elsewhere) elsewhere.focus();
      await release();
      await waitFor(() => button.form.getAttribute('aria-busy') === 'false', 'auth form still busy');
      observer.disconnect();
      assert(announcements === 1, 'busy announcements: ' + announcements);
      assert(!button.disabled && page.textContent.includes(message), 'final status: ' + page.textContent);
      assert(document.activeElement === target, 'focus on ' + document.activeElement.id + ' instead of ' + target.id);
    }
    await attempt(errorBox(), 'Operation failed.');
    assert(!errorBox().hidden && errorBox().textContent.includes('UNAVAILABLE'), 'missing auth error');
    if (connect) {
      await attempt(elsewhere, 'Operation failed.');
      await attempt(document.getElementById('view-title'), 'History loaded.');
      assert(!field().value && refresh(), 'token retry did not connect');
    } else {
      dry.checked = true;
      await attempt(button, 'You remain signed in.');
      await attempt(elsewhere, 'You remain signed in.');
      dry.checked = false;
      await attempt(document.getElementById('auth-title'), 'Signed out of this tab.');
      assert(signedOut() && button.form.hidden && !refresh(), 'logout kept the session');
    }
    await accessible();
  } else if (recipe === 'correct-token') {
    await loaded();
    submit(TOKEN + '\\u200b');
    await shownError();
    const message = errorBox().textContent;
    assert(message.includes('The token') && message.includes('kronik token create') && !message.includes('connection'), 'wrong token error: ' + message);
    assert(!message.includes(TOKEN) && document.activeElement === errorBox(), 'token exposed or error not focused');
    assert(status().includes('OIDC: ' + PRINCIPAL) && refresh(), 'bad token cleared the current session');
    submit(TOKEN + '\\n');
    await waitFor(() => status().includes('Bearer token'), 'corrected bearer');
    await loaded();
    assert(errorBox().hidden && field().value === '', 'successful retry kept the error or token');
  } else if (recipe === 'clear-connect' || recipe === 'clear-oidc') {
    if (recipe === 'clear-oidc') await loaded();
    else await waitFor(() => signedOut(), 'initial');
    submit(TOKEN);
    await shownError();
    assert(signedOut() && field().value === '' && !refresh(), 'auth failure kept the bearer');
    assert(document.getElementById('logout-form').hidden, 'auth failure kept the logout form');
    assert(document.getElementById('view-content').childElementCount === 0, 'auth failure left data');
  } else if (recipe === 'keep-policy' || recipe === 'keep-policy-bearer') {
    if (recipe === 'keep-policy-bearer') {
      await waitFor(() => signedOut(), 'initial');
      submit(TOKEN);
      await waitFor(() => status().includes('Bearer token'), 'bearer');
    } else {
      await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    }
    await waitFor(() => {
      const button = document.getElementById('promote-button');
      return button && !button.disabled;
    }, 'promote');
    document.getElementById('promote-reason').value = 'Synthetic policy refusal';
    document.getElementById('promote-form').requestSubmit();
    await waitFor(() => document.activeElement === errorBox() && errorBox().textContent.includes(expected), 'focused error');
    assert(!signedOut(), 'policy error signed out');
    assert(document.getElementById('proposal-detail'), 'proposal cleared');
    assert(errorBox().textContent.includes('Read the diff.'), 'hint missing');
    assert(errorBox().textContent.includes('docs: kronik explain ' + expected), 'docs line missing');
    assert(document.getElementById('status').textContent.includes('Operation failed'), 'operation-failed not announced');
    assert(!errorBox().textContent.includes('Not signed in'), 'error announced sign-out');
    if (recipe === 'keep-policy') assert(field().value === KEPT, 'password field changed');
    else {
      document.getElementById('refresh-button').click();
      await waitFor(() => document.getElementById('status').textContent.includes('Proposals loaded.'), 'refresh');
      assert(status().includes('Bearer token') && !signedOut(), 'refresh signed out');
    }
  } else if (recipe === 'clear-policy') {
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    await waitFor(() => document.getElementById('promote-button'), 'promote');
    document.getElementById('promote-reason').value = 'Synthetic auth refusal';
    document.getElementById('promote-form').requestSubmit();
    await waitFor(() => signedOut(), 'still signed in');
    await shownError();
    assert(field().value === '' && document.getElementById('view-content').childElementCount === 0, 'auth failure did not clear');
    assert(errorBox().textContent.includes(expected), 'auth code missing');
  } else if (recipe === 'hide-forms') {
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    await waitFor(() => document.getElementById('proposal-detail') && document.getElementById('view-content').getAttribute('aria-busy') === 'false', 'detail');
    // No diff to approve, and the daemon refuses both forms (#1624).
    assert(!document.getElementById('promote-form') && !document.getElementById('promote-button'), 'promote offered');
    assert(!document.getElementById('approve-form') && !document.getElementById('approve-button'), 'approve offered');
    assert(!document.getElementById('diff-responses'), 'diff rendered');
    const text = document.getElementById('view-content').textContent;
    assert(text.includes(CASE === 'forms-hidden-running' ? 'Replay is running.' : 'Replay failed.') && text.includes('Promotion is not available'), 'notice missing');
    if (CASE === 'forms-hidden-failed') assert(text.includes('Synthetic replay failure.'), 'recorded error missing');
  } else if (recipe === 'enter-promote' || recipe === 'real-promote') {
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    await waitFor(() => {
      const button = document.getElementById('promote-button');
      return button && !button.disabled;
    }, 'promote');
    const dry = document.getElementById('promote-dry-run');
    assert(dry.checked, 'dry-run not default on');
    assert(document.getElementById('approve-form') && document.getElementById('diff-responses'), 'finished proposal lost approve or its diff');
    dry.checked = false;
    dry.dispatchEvent(new Event('change'));
    const button = document.getElementById('promote-button');
    assert(button.textContent.includes('p-1') && button.textContent.includes('production will change'), 'button name');
    const described = (button.getAttribute('aria-describedby') || '').split(' ').filter(Boolean).map(function (id) {
      const node = document.getElementById(id);
      return node ? node.textContent : '';
    }).join(' ');
    assert(described.includes('a real promotion changes production'), 'warning missing');
    document.getElementById('promote-reason').value = recipe === 'enter-promote' ? 'Synthetic enter must not promote' : 'Synthetic real promotion';
    document.getElementById('promote-reason').focus();
    if (recipe === 'enter-promote') {
      const pressed = await fetch('/press-enter', { method: 'POST' });
      assert(pressed.ok, 'press-enter failed');
      const ax = await pressed.json();
      assert(ax.name && ax.name.includes('production will change') && ax.name.includes('p-1'), 'accessible name');
      await waitFor(() => document.activeElement === button, 'enter did not move focus to the promote button');
      assert(posts.length === 0, 'Enter sent a POST: ' + JSON.stringify(posts));
      assert(document.getElementById('error').hidden, 'enter showed an error');
      assert(!document.getElementById('promote-result').textContent, 'enter wrote a result');
    } else {
      button.focus();
      button.click();
      refresh().focus();
      await waitFor(() => document.getElementById('promote-result').textContent.includes('Promote proposal result'), 'result');
      assert(document.activeElement === refresh(), 'promotion took focus back from Refresh');
      assert(document.getElementById('status').textContent === 'Promote proposal completed.', 'same-view status');
      assert(document.getElementById('promote-result').textContent.includes('18446744073709551615'), 'receipt rounded the deployment LSN');
    }
  } else if (recipe === 'refresh-mutation') {
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    const form = detail.form || 'promote';
    const id = (part) => document.getElementById(form + '-' + part);
    await waitFor(() => id('button') && !id('button').disabled, form);
    const dry = id('dry-run');
    const real = detail.outcome !== 'dry';
    if (real) {
      dry.checked = false;
      dry.dispatchEvent(new Event('change'));
    }
    id('reason').value = real ? 'Synthetic refresh ' + form : 'Synthetic dry refresh';
    const result = id('result');
    id('form').requestSubmit();
    await held('promote');
    assertPending(result);
    if (detail.leave === 'hash') location.hash = '#history';
    else if (detail.leave === 'another-proposal') location.hash = '#proposals/p-2';
    else document.getElementById('refresh-button').click();
    const viewFails = detail.leave === 'failed-refresh';
    const viewStatus = viewFails ? 'Could not load Proposals.' : detail.leave === 'hash' ? 'History loaded.' : 'Proposals loaded.';
    if (detail.settle === 'during') await held('proposal');
    else await waitFor(() => document.getElementById('status').textContent.includes(viewStatus), 'view settled before release');
    await release();
    await waitFor(() => result.getAttribute('aria-busy') === 'false', 'replaced result still busy');
    if (detail.settle === 'during') {
      const page = document.getElementById('status').textContent;
      assert(page === 'Loading…', 'outcome replaced loading: ' + page);
      assert(errorBox().hidden, 'error before the view finished');
      const view = await fetch('/release-view', { method: 'POST' });
      assert(view.ok, 'release-view failed');
    }
    if (detail.outcome === 'dry') {
      assert(document.getElementById('status').textContent === 'Proposals loaded.', 'dry run status ' + document.getElementById('status').textContent);
      assert(errorBox().hidden, 'dry run error');
    } else {
      const label = form === 'approve' ? 'Approve proposal p-1' : 'Promote proposal p-1';
      const page = document.getElementById('status');
      await waitFor(() => page.textContent.includes(viewStatus), 'new view');
      if (detail.outcome === 'completed') {
        assert(page.textContent.includes(label + ' completed.'), 'missing completion: ' + page.textContent);
      } else if (detail.outcome === 'failed') {
        assert(page.textContent.includes(label + ' failed.'), 'missing refusal: ' + page.textContent);
        assert(errorBox().textContent.includes(label), 'refusal lacks the original action');
        assert(errorBox().textContent.includes(expected || (viewFails ? 'POLICY_DENIED' : 'UNAVAILABLE')), 'lost the API error');
      } else assertLost(label, 'Refresh proposal p-1 to see its status.');
      if (!viewFails && detail.outcome === 'completed') {
        assert(errorBox().hidden && !errorBox().textContent, 'success showed an error');
        assert(document.activeElement === document.getElementById('view-title'), 'success moved focus');
      } else assert(!errorBox().hidden && document.activeElement === errorBox(), 'error not visible and focused');
      if (viewFails) {
        assert(errorBox().textContent.includes('Synthetic load failure.'), 'lost the load failure');
        await accessible();
        refresh().click();
        await waitFor(() => document.getElementById('status').textContent === 'Proposals loaded.', 'retry repeated the outcome');
        assert(errorBox().hidden, 'retry left a stale error');
      }
      if (detail.leave === 'another-proposal') {
        assert(location.hash === '#proposals/p-2' && document.getElementById('proposal-detail-title').textContent === 'Proposal p-2', 'left the second proposal');
        await accessible();
      }
    }
  } else if (recipe === 'lost-answer') {
    // The connection closes while the request is pending, or its 200 answer
    // cannot be read, and the form stays on the page (issues 1909, 1939).
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    const id = (part) => document.getElementById(detail.form + '-' + part);
    await waitFor(() => id('button') && !id('button').disabled, 'form');
    if (!detail.dry) {
      id('dry-run').checked = false;
      id('dry-run').dispatchEvent(new Event('change'));
    }
    id('reason').value = 'Synthetic lost answer';
    const form = document.forms.namedItem(detail.form + '-form');
    form.requestSubmit();
    await held('promote');
    assertPending(id('result'));
    await release();
    if (detail.dry) {
      // A dry run could not have changed anything: it keeps its retry.
      const message = {
        unreadable: 'The API returned an invalid JSON response (HTTP 200).',
        invalid: detail.form === 'approve' ? 'The API returned an invalid approval receipt.' : 'The API returned an invalid promotion receipt.',
        lost: 'The API could not be reached. Check the connection and try again.',
      }[detail.outcome];
      await waitFor(() => document.activeElement === errorBox() && errorBox().textContent === message, 'dry run error');
      assert(document.getElementById('status').textContent === 'Operation failed. See the error above.', 'dry run status: ' + document.getElementById('status').textContent);
      assert(!id('button').disabled, 'the dry run cannot be repeated');
      assert(id('result').getAttribute('aria-busy') === 'false', 'failed dry run left its result busy');
    } else {
      await waitFor(() => document.activeElement === errorBox() && errorBox().textContent.includes('may have been sent'), 'lost answer');
      assertLost(detail.label, detail.view);
      assert(!id('result').textContent, 'unconfirmed change showed a result');
      assert(id('result').getAttribute('aria-busy') === 'false', 'lost answer left its result busy');
      // A second request could repeat the change: the form waits for a refresh, and its disabled button says why.
      assert(id('button').disabled, 'the form offers the change again');
      assert(id('scope').textContent.includes('may have been sent'), 'the disabled button does not say why: ' + id('scope').textContent);
      assert(form.isConnected, 'form gone');
      let entered = false;
      id('reason').addEventListener('keydown', (event) => { entered = event.key === 'Enter'; }, { once: true });
      const pressed = await fetch('/press-enter?form=' + detail.form, { method: 'POST' });
      assert(pressed.ok && entered, 'Enter did not reach the reason field');
      id('button').click();
      form.requestSubmit();
      await accessible();
      assert(id('button').disabled && errorBox().textContent.includes('may have been sent'), 'a second submit changed the page: ' + errorBox().textContent);
    }
  } else if (recipe === 'held-mutation') {
    // The promote is held until the page shows it pending, then answered:
    // the result is shown, no longer busy, and focus comes back (issue 2074).
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    await waitFor(() => {
      const button = document.getElementById('promote-button');
      return button && !button.disabled;
    }, 'promote');
    const button = document.getElementById('promote-button');
    const result = document.getElementById('promote-result');
    if (!detail.dry) {
      document.getElementById('promote-dry-run').checked = false;
      document.getElementById('promote-dry-run').dispatchEvent(new Event('change'));
    }
    document.getElementById('promote-reason').value = 'Synthetic held promote';
    button.focus();
    button.click();
    assert(document.activeElement === document.getElementById('promote-section-title'), 'lost focus when disabling Promote');
    await held('promote');
    assertPending(result);
    assert(button.disabled, 'pending button enabled');
    assert(!result.textContent, 'result before the answer: ' + result.textContent);
    await release();
    await waitFor(() => result.getAttribute('aria-busy') === 'false', 'result still busy');
    const heading = detail.dry ? 'Dry run result — nothing changed' : 'Promote proposal result';
    assert(result.firstChild && result.firstChild.textContent === heading, 'result heading: ' + result.textContent);
    const page = document.getElementById('status').textContent;
    assert(page === (detail.dry ? 'Promote proposal dry run completed. Nothing changed.' : 'Promote proposal completed.'), 'final status: ' + page);
    // A dry run can be sent again: focus returns to its button. A real one is done: focus goes to its result.
    const focused = detail.dry ? button : result.firstChild;
    assert(document.activeElement === focused, 'focus on ' + (document.activeElement && (document.activeElement.id || document.activeElement.tagName)));
    assert(button.disabled === !detail.dry, 'button state after the answer');
    await accessible();
  } else if (recipe === 'real-failed') {
    await waitFor(() => status().includes('OIDC: ' + PRINCIPAL), 'session');
    await waitFor(() => {
      const button = document.getElementById('promote-button');
      return button && !button.disabled;
    }, 'promote');
    const dry = document.getElementById('promote-dry-run');
    dry.checked = false;
    dry.dispatchEvent(new Event('change'));
    document.getElementById('promote-reason').value = 'Synthetic real failure';
    document.getElementById('promote-form').requestSubmit();
    await waitFor(() => document.activeElement === errorBox() && errorBox().textContent.includes(expected), 'focused error');
    assert(document.getElementById('status').textContent.includes('failed'), 'failure not announced');
    if (expected === 'PROPOSAL_STALE') {
      assert(document.getElementById('diff-responses'), 'stale proposal lost its diff');
      assert(!document.querySelector('#approve-form, #promote-form'), 'stale proposal still offers a mutation');
    } else {
      assert(document.getElementById('promote-form'), 'form gone');
      assert(!document.getElementById('promote-button').disabled, 'button stayed disabled');
    }
  } else throw new Error('unknown recipe');
  if (checkMutation) {
    const endpoint = location.origin + '/v1/proposals/p-1/' + (detail.form || 'promote');
    assert(posts.length === 1 && posts[0] === endpoint, 'expected one POST to ' + endpoint + ', got ' + JSON.stringify(posts));
  }
  assert(performance.getEntriesByType('navigation').length === 1, 'page reloaded');
}
run().then(() => finish(true, 'ok')).catch((error) => finish(false, String(error && error.message || error)));
`;
}

function expects(item, seen) {
  const bearer = (value) => value === `Bearer ${TOKEN}`;
  const none = seen.authorization.every((value) => !value);
  if (item.network === 'actors') return none && seen.served.actors >= 1 && seen.pages === 1;
  if (item.network === 'session') return none && seen.served.session >= 1 && seen.served.actors >= 1;
  if (item.recipe === 'keep-oidc') return seen.pages === 1 && seen.session >= 3 && bearer(seen.authorization[2])
    && bearer(seen.servedAuth.session.at(-1)) && seen.actors === 3 && !seen.actorAuth[0] && !seen.actorAuth[1] && bearer(seen.actorAuth[2]);
  if (item.recipe === 'clear-oidc') return seen.actors === 1 && !seen.actorAuth[0] && seen.session === 2 && bearer(seen.authorization[2]);
  if (item.network === 'session-after-1') return bearer(seen.servedAuth.session.at(-1)) && bearer(seen.servedAuth.actors[0]);
  if (item.recipe === 'keep-load') return none && seen.actors === 2 && seen.session >= 1;
  if (item.recipe === 'keep-session') return none && seen.session === 2 && seen.actors === (item.name === 'startup-session-navigate' ? 0 : 1);
  if (item.recipe === 'clear-load') return none && seen.actors === 1 && seen.pages === 1;
  if (item.recipe === 'keep-connect') return seen.session === 3 && bearer(seen.authorization[1]) && bearer(seen.authorization[2]) && seen.actors === 1 && bearer(seen.actorAuth[0]);
  if (item.recipe === 'keep-bearer-load') return seen.actors === 2 && bearer(seen.actorAuth[0]) && bearer(seen.actorAuth[1]);
  if (item.recipe === 'connect-ok') return seen.session === 2 && bearer(seen.authorization[1]) && seen.actors === 1 && bearer(seen.actorAuth[0]);
  if (item.recipe === 'held-auth') return item.logout
    ? none && seen.logout === 4 && seen.session === 2 && seen.actors === 1
    : seen.session === 4 && seen.authorization.slice(1).every(bearer) && seen.actors === 1;
  if (item.recipe === 'correct-token') return seen.session === 2 && seen.actors === 2
    && seen.authorization.every((value, i) => i < 2 ? !value : bearer(value));
  if (item.recipe === 'clear-connect') return seen.actors === 0 && seen.session === 2 && bearer(seen.authorization[1]);
  if (item.recipe === 'keep-policy' || item.recipe === 'clear-policy') {
    return none && seen.proposal === 1 && seen.promote === 1 && seen.pages === 1 && seen.session >= 1;
  }
  if (item.recipe === 'keep-policy-bearer') {
    return seen.session === 2 && bearer(seen.authorization[1]) && seen.promote === 1 && bearer(seen.promoteAuth[0])
      && seen.proposal === 2 && seen.proposalAuth.every(bearer) && seen.pages === 1;
  }
  if (item.recipe === 'hide-forms' || item.recipe === 'enter-promote') {
    return none && seen.proposal === 1 && seen.promote === 0 && seen.pages === 1 && seen.session >= 1;
  }
  if (item.recipe === 'real-promote') {
    const body = seen.promoteBodies && seen.promoteBodies[0];
    return none && seen.promote === 1 && seen.pages === 1 && body && body.dry_run === false
      && body.reason === 'Synthetic real promotion';
  }
  if (item.recipe === 'refresh-mutation') {
    const body = seen.promoteBodies && seen.promoteBodies[0];
    const real = item.outcome !== 'dry';
    const reason = real ? `Synthetic refresh ${item.form || 'promote'}` : 'Synthetic dry refresh';
    if (!(none && seen.pages === 1 && seen.session >= 1 && seen.promote === 1 && body && body.dry_run === !real && body.reason === reason)) return false;
    if (item.outcome === 'dry') return seen.promoteAborted && seen.proposal >= 2;
    if (item.outcome === 'lost') return seen.proposal >= 2 && seen.promoteAborted;
    if (item.leave === 'hash') return seen.actors >= 1 && seen.proposal === 1 && seen.promoteReplied && !seen.promoteAborted;
    if (item.leave === 'another-proposal') return seen.proposal === 2 && seen.promoteReplied && !seen.promoteAborted;
    return seen.proposal >= 2 && seen.promoteReplied && !seen.promoteAborted;
  }
  if (item.recipe === 'held-mutation') {
    const body = seen.promoteBodies && seen.promoteBodies[0];
    return none && seen.promote === 1 && seen.proposal === 1 && seen.pages === 1 && seen.promoteReplied && !seen.promoteAborted
      && body && body.dry_run === Boolean(item.dry) && body.reason === 'Synthetic held promote';
  }
  if (item.recipe === 'real-failed') {
    const body = seen.promoteBodies && seen.promoteBodies[0];
    const reads = item.code === 'PROPOSAL_STALE' ? 2 : 1;
    return none && seen.promote === 1 && seen.proposal === reads && seen.pages === 1 && body
      && body.dry_run === false && body.reason === 'Synthetic real failure';
  }
  if (item.recipe === 'lost-answer') {
    const body = seen.promoteBodies && seen.promoteBodies[0];
    const settled = item.outcome === 'lost' ? seen.promoteAborted : seen.promoteReplied && !seen.promoteAborted;
    return none && seen.promote === 1 && seen.proposal === 1 && seen.pages === 1 && settled
      && body && body.dry_run === Boolean(item.dry) && body.reason === 'Synthetic lost answer'
      && (item.form !== 'approve' || body.diff_hash === 'abc');
  }
  return false;
}

function replyBytes(reply) {
  if (reply.raw !== undefined) return Buffer.from(reply.raw);
  return Buffer.from(JSON.stringify(reply.body));
}

async function runCase(origin, item) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  activeProfile = profile;
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/?case=${item.name}${item.hash || ''}`), { stdio: ['ignore', 'ignore', 'pipe'], detached: true });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const result = await new Promise((resolve) => {
    // Only a failure waits this long. The first Chrome of a hosted runner
    // has taken over 15 s to load the page.
    const timer = setTimeout(() => resolve({ ok: false, detail: 'chrome timeout', stderr }), 60000);
    function done(value) {
      clearTimeout(timer);
      resolve(value);
    }
    child.on('exit', (code) => done({ ok: false, detail: `chrome exited ${code}`, stderr }));
    global.currentResult = done;
  });
  try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  fs.rmSync(profile, { recursive: true, force: true });
  return result;
}

async function main() {
  if (!fs.existsSync(chromeBin)) throw new Error(`chrome not found: ${chromeBin}`);
  let current = null;
  let heldAuth = null;
  const seen = { session: 0, actors: 0, proposal: 0, promote: 0, pages: 0, released: false, promoteAborted: false, promoteReplied: false, heldPromote: null, heldProposal: null, viewReleased: false, token: {}, authorization: [], actorAuth: [], proposalAuth: [], promoteAuth: [], promoteBodies: [], served: { session: 0, actors: 0 }, servedAuth: { session: [], actors: [] } };
  function replyHeld(held) {
    if (!held || held.res.writableEnded || held.res.destroyed) return;
    held.res.writeHead(held.reply.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    held.res.end(replyBytes(held.reply));
  }
  function releasePromote() {
    const held = seen.heldPromote;
    seen.heldPromote = null;
    if (!held) return;
    if (!current || current.outcome === 'lost' || seen.promoteAborted) {
      seen.promoteAborted = true;
      held.res.destroy();
      return;
    }
    seen.promoteReplied = true;
    replyHeld(held);
  }
  function releaseView() {
    const held = seen.heldProposal;
    seen.heldProposal = null;
    seen.viewReleased = true;
    replyHeld(held);
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const served = serveUi(req, res, driver());
    if (served) {
      if (served === 'page') seen.pages += 1;
      return;
    }
    if (req.method === 'GET' && url.pathname === '/held') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ promote: seen.promoteBodies.length > 0, proposal: Boolean(seen.heldProposal), auth: Boolean(heldAuth) }));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/release') {
      seen.released = true;
      releasePromote();
      replyHeld(heldAuth);
      heldAuth = null;
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === 'POST' && url.pathname === '/release-view') {
      releaseView();
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === 'POST' && url.pathname === '/result') {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        res.writeHead(204);
        res.end();
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (global.currentResult) global.currentResult({ ...body, stderr: '', seen: {
          ...seen, authorization: [...seen.authorization], actorAuth: [...seen.actorAuth],
          proposalAuth: [...seen.proposalAuth], promoteAuth: [...seen.promoteAuth],
          promoteBodies: [...seen.promoteBodies],
          served: { ...seen.served }, servedAuth: { session: [...seen.servedAuth.session], actors: [...seen.servedAuth.actors] },
        } });
      });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/axe') {
      withPage(activeProfile, axeViolations).then((violations) => {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(violations));
      }, (error) => {
        res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
        res.end(String(error && error.message || error));
      });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/press-enter') {
      const reason = `${url.searchParams.get('form') || 'promote'}-reason`;
      (async () => {
        try {
          const name = await withPage(activeProfile, async (send) => {
            let button;
            if (!url.searchParams.has('submit')) {
              await send('Accessibility.enable');
              const tree = await send('Accessibility.getFullAXTree');
              button = (tree.nodes || []).find((node) => node.role && node.role.value === 'button' && String(node.name && node.name.value || '').includes('production will change'));
              await send('Runtime.evaluate', { expression: `document.getElementById(${JSON.stringify(reason)}).focus()` });
            }
            await send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
            await send('Input.dispatchKeyEvent', { type: 'char', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: String.fromCharCode(13) });
            await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
            return button ? button.name.value : '';
          });
          res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ name }));
        } catch (error) {
          res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
          res.end(String(error && error.message || error));
        }
      })();
      return;
    }
    if (!current) {
      res.writeHead(500);
      res.end();
      return;
    }
    const route = url.pathname === '/v1/auth/session' ? 'session'
      : url.pathname === '/v1/auth/logout' && req.method === 'POST' ? 'logout'
      : url.pathname === '/v1/actors' ? 'actors'
      : ['/v1/proposals/p-1', '/v1/proposals/p-2'].includes(url.pathname) && req.method === 'GET' ? 'proposal'
      : ['/v1/proposals/p-1/diff', '/v1/proposals/p-2/diff'].includes(url.pathname) && req.method === 'GET' ? 'diff'
      : ['/v1/proposals/p-1/promote', '/v1/proposals/p-1/approve'].includes(url.pathname) && req.method === 'POST' ? 'promote'
      : '';
    if (!route) {
      res.writeHead(404, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ error: { code: 'NOT_FOUND', message: url.pathname } }));
      return;
    }
    // Chrome can silently retry a POST whose socket died with no response
    // byte (a lost answer's destroy), once per pooled socket. The retries
    // are transport artifacts this fixture manufactures, not app behavior:
    // kill them before they count, or the browser's fetch never settles.
    if (route === 'promote' && current.outcome === 'lost' && seen.released) {
      res.destroy();
      return;
    }
    if (route !== 'diff') seen[route] += 1;
    const authorization = req.headers.authorization || '';
    seen.authorization.push(authorization);
    if (route === 'actors') seen.actorAuth.push(authorization);
    if (route === 'proposal') seen.proposalAuth.push(authorization);
    if (route === 'promote') seen.promoteAuth.push(authorization);
    const hold = current.network && !seen.released && (
      current.network === route || (current.network === 'session-after-1' && route === 'session' && seen.session > 1)
    );
    if (hold) {
      res.destroy();
      return;
    }
    const reply = route === 'diff' ? okDiff()
      : url.pathname === '/v1/proposals/p-2' ? proposal('evaluated', 'p-2')
      : current[route](seen[route], req.headers);
    if (reply.drop) {
      res.destroy();
      return;
    }
    if (route === 'session' || route === 'actors') {
      seen.served[route] += 1;
      seen.servedAuth[route].push(authorization);
    }
    if ((current.recipe === 'held-auth' && (route === 'logout' || (route === 'session' && authorization)))
        || (current.name === 'startup-session-moved' && route === 'session' && seen.session === 2)) {
      heldAuth = { res, reply };
      req.resume();
      return;
    }
    if (route === 'proposal' && current.settle === 'during' && seen.proposal > 1 && !seen.viewReleased) {
      seen.heldProposal = { res, reply };
      return;
    }
    const send = () => {
      res.writeHead(reply.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(replyBytes(reply));
    };
    if (req.method === 'POST') {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        if (route === 'promote') {
          try { seen.promoteBodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
          catch { seen.promoteBodies.push(null); }
          if (current.hold) {
            const token = seen.token;
            res.on('close', () => {
              if (seen.token !== token || seen.promoteReplied || res.writableEnded) return;
              seen.promoteAborted = true;
            });
            seen.heldPromote = { res, reply };
            return;
          }
        }
        send();
      });
      req.resume();
      return;
    }
    send();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const failures = [];
  try {
    for (const item of cases) {
      current = item;
      seen.session = 0;
      seen.logout = 0;
      heldAuth = null;
      seen.actors = 0;
      seen.proposal = 0;
      seen.promote = 0;
      seen.pages = 0;
      seen.released = false;
      seen.authorization = [];
      seen.actorAuth = [];
      seen.proposalAuth = [];
      seen.promoteAuth = [];
      seen.promoteBodies = [];
      seen.servedAuth = { session: [], actors: [] };
      seen.promoteAborted = false;
      seen.promoteReplied = false;
      seen.heldPromote = null;
      seen.heldProposal = null;
      seen.viewReleased = false;
      seen.token = {};
      const result = await runCase(origin, item);
      const network = result.seen ? expects(item, result.seen) : false;
      if (!result.ok || result.loads !== 1 || !network) {
        failures.push(`${item.name}: ${result.detail || 'network'} loads=${result.loads} network=${network} status=${result.status || ''} field=${result.field || ''}`);
        console.error('FAIL', item.name, result.detail);
      } else {
        console.log('ok', item.name);
      }
    }
  } finally {
    server.close();
  }
  if (failures.length) {
    console.error(failures.join('\n'));
    process.exit(1);
  }
  console.log(`ok ${cases.length} session-retry cases`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
