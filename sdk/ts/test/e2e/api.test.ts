/**
 * The testkit's `api` against a real test host (`kronik test-host`), with the
 * cases every SDK's testkit runs (sdk/testdata/testhost-api.json). They need
 * a kronik binary in KRONIK_BIN: scripts/ci.sh ts runs them after it builds
 * one.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { TestHost } from '../../testkit/index.ts';

test('send and state use literal actor keys', async (t) => {
  const actors = JSON.parse(readFileSync(new URL('../../../testdata/testhost-actors.json', import.meta.url), 'utf8')) as Record<string, string>;
  const wasm = fileURLToPath(new URL('../../../../tests/guests/counter.wasm', import.meta.url));
  const host = await TestHost.start({ dir: null, wasm: [wasm] });
  t.after(() => host.close());
  for (const actor of Object.keys(actors)) await host.send(actor, 'store', actor);
  for (const [actor, path] of Object.entries(actors)) {
    assert.partialDeepStrictEqual(await host.api('GET', path), { status: 200, body: { state: [{ key: 'stored', text: actor }] } }, path);
    assert.deepEqual((await host.state(actor)).get('stored'), new TextEncoder().encode(actor), actor);
  }
});

interface Case {
  request: { method: string; path: string; query?: string; body?: unknown };
  answer: { status: number; body: unknown };
}

const { cases } = JSON.parse(readFileSync(new URL('../../../testdata/testhost-api.json', import.meta.url), 'utf8')) as { cases: Case[] };

test('api requests answer as the shared fixture says', async (t) => {
  const host = await TestHost.start({ dir: null });
  t.after(() => host.close());
  for (const { request, answer } of cases) {
    assert.deepEqual(await host.api(request.method, request.path, request.body, { query: request.query }), answer, `${request.method} ${request.path}`);
  }
});
