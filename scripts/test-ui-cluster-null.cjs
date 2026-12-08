#!/usr/bin/env node
'use strict';
/*
 * Admin UI cluster view nulls (issue 1363). The cluster-status schema says a
 * null field is unsupported, stale or unobserved, and the route omits no
 * field. The view shows such a null as null, in the top-level fields and in
 * the shard and member cells, not as the em dash the rest of the page uses
 * for an absent value; a false or 0 beside it stays false or 0, and a
 * non-member's {member: false} stays the boolean false.
 * Run: node scripts/test-ui-cluster-null.cjs
 * Chrome: $KRONIK_CHROME or /usr/bin/google-chrome. No package install.
 */
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const { chromeBin, sleep, connect, chromeArgs, serveUi } = require('./test-ui-common.cjs');

const local = {
  term: 2, role: 'LEADER', leader_term: 2, leader_member_id: 1, commit_index: 7, applied_index: 7,
  persisted_index: 7, durable_index: 7, voters: [1, 2, 3], learners: [], backfilling: false,
};
const member = (id, observed) => ({
  member_id: id, name: `m${id}`, advertise: `127.0.0.1:${7000 + id}`, labels: {}, persisted_phase: 'ACTIVE',
  committed_engine_version: 'e1', engine_version: observed ? 'e1' : null,
  registered_boot_id: null, registered_incarnation: 1, registration_metadata_index: 1,
  observed_boot_id: null, observed_incarnation: observed ? 1 : null,
  metadata_recovery_admitted: true, execution_admitted: true, live: observed, fresh: observed,
  observation_age_ms: observed ? 0 : null, free_disk_bytes: observed ? 0 : null, clock_unix_ms: observed ? 0 : null,
  metadata_lag: observed ? 0 : null, groups: [], ready: observed,
});
// A member report: shard 0 and member 1 observed with false and 0, shard 1
// and member 2 unobserved (null) in the same columns.
const report = {
  member: true, cluster_id: 'c-1', local_member_id: 1, metadata_durable_index: 5,
  configuration_epoch: null, active_barrier: null, observation_timeout_ms: 1000,
  metadata: { shard_id: null, leader_member_id: 1, local, under_replicated: false },
  shards: [
    { shard_id: 0, leader_member_id: 1, local, under_replicated: false },
    { shard_id: 1, leader_member_id: null, local: null, under_replicated: null },
  ],
  members: [member(1, true), member(2, false)],
};
let status = report;

// The cluster section as text: its fields by name, and each table's rows
// as objects keyed by the column headings.
const READ = `(() => {
  const area = document.getElementById('cluster-status');
  if (!area) return null;
  const fields = Object.fromEntries([...area.querySelectorAll('dt')].map((dt) => [dt.textContent, dt.nextElementSibling.textContent]));
  const tables = Object.fromEntries([...area.querySelectorAll('table')].map((table) => {
    const heads = [...table.querySelectorAll('thead th')].map((th) => th.textContent);
    const rows = [...table.querySelectorAll('tbody tr')].map((tr) => Object.fromEntries([...tr.children].map((td, i) => [heads[i], td.textContent])));
    return [table.querySelector('caption').textContent, rows];
  }));
  return { fields, tables, dash: area.textContent.includes('\\u2014') };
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
    if (url.pathname === '/v1/cluster/status') return reply(200, status);
    reply(404, { error: { code: 'NOT_FOUND', message: url.pathname } });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kronik-ui-'));
  const child = spawn(chromeBin, chromeArgs(profile, `${origin}/ui/#cluster`), { stdio: 'ignore', detached: true });
  const page = await connect(profile);
  const evaluate = async (expression) => {
    const reply = await page.send('Runtime.evaluate', { expression, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(`${expression.slice(0, 60)}: ${JSON.stringify(reply.exceptionDetails)}`);
    return reply.result.value;
  };
  // The cluster view has loaded and `ready` holds for what it shows.
  async function shown(ready) {
    for (const start = Date.now(); Date.now() - start < 8000; await sleep(20)) {
      const view = await evaluate(`document.getElementById('status')?.textContent === 'Cluster loaded.' ? ${READ} : null`);
      if (view && ready(view)) return view;
    }
    throw new Error(`timeout: ${await evaluate(`document.getElementById('status')?.textContent + ' | ' + document.getElementById('error')?.textContent`)}`);
  }
  try {
    const view = await shown((v) => v.fields['cluster id'] === 'c-1');
    assert.equal(view.dash, false, 'a null cluster field is shown as an em dash');
    assert.equal(view.fields['configuration epoch'], 'null');
    assert.equal(view.fields['active barrier'], 'null');
    assert.equal(view.fields.member, 'true');

    const [observed, unobserved] = view.tables.shards;
    assert.equal(observed['under replicated'], 'false');
    assert.equal(observed['shard id'], '0');
    assert.match(observed.local, /"role": "LEADER"/);
    assert.equal(unobserved['under replicated'], 'null');
    assert.equal(unobserved['leader member id'], 'null');
    assert.equal(unobserved.local, 'null');

    const [live, silent] = view.tables.members;
    for (const column of ['metadata lag', 'free disk bytes', 'observation age ms']) {
      assert.equal(live[column], '0', column);
      assert.equal(silent[column], 'null', column);
    }
    assert.equal(live.live, 'true');
    assert.equal(silent.live, 'false');
    assert.equal(silent['engine version'], 'null');

    // A node that is not a member answers {member: false}: still false.
    status = { member: false };
    await evaluate(`document.getElementById('refresh-button').click()`);
    const alone = await shown((v) => !('cluster id' in v.fields));
    assert.deepEqual(alone, { fields: { member: 'false' }, tables: {}, dash: false });
  } finally {
    page.close();
    try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ }
    fs.rmSync(profile, { recursive: true, force: true });
    server.close();
  }
  console.log('ok cluster-null');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
