import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { TestHost } from '../../testkit/index.ts';

test('warm builds and test hosts follow inherited settings and shared modules', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'kronik-build-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const sdk = resolve(import.meta.dirname, '../..');
  const examples = resolve(sdk, '../../examples');
  const dir = join(root, 'counter-ts');
  mkdirSync(join(dir, 'src'), { recursive: true });
  const installed = join(dir, 'node_modules/@kronik/sdk');
  mkdirSync(installed, { recursive: true });
  for (const name of ['package.json', 'src', 'testkit', 'types', 'wit']) {
    symlinkSync(join(sdk, name), join(installed, name));
  }
  symlinkSync(join(sdk, 'node_modules'), join(root, 'node_modules'), 'dir');
  for (const file of ['package.json', 'tsconfig.json', 'src/counter.ts']) {
    copyFileSync(join(examples, 'counter-ts', file), join(dir, file));
  }
  const base = join(root, 'tsconfig.base.json');
  const step = join(root, 'step.ts');
  const config = JSON.parse(readFileSync(join(examples, 'tsconfig.base.json'), 'utf8'));
  writeFileSync(base, JSON.stringify(config));
  writeFileSync(step, 'export const step = 1;');
  writeFileSync(join(dir, 'src/actor.ts'), `
    import { counter } from './counter.ts';
    import { step } from '../../step.ts';
    export default counter(step);
  `);

  const bin = process.env.KRONIK_BIN ?? 'kronik';
  const build = (...args: string[]) => JSON.parse(execFileSync(bin, ['--json', 'build', '--dir', dir, ...args], { encoding: 'utf8' }));
  const fails = (diagnostic: RegExp) => {
    for (const args of [[], ['--force']]) {
      const result = spawnSync(bin, ['build', '--dir', dir, ...args], { encoding: 'utf8' });
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, diagnostic);
    }
  };
  const increment = async () => {
    const host = await TestHost.start({ dir });
    try {
      return (await host.http('POST', '/counter/a/increment')).json();
    } finally {
      await host.close();
    }
  };

  const first = build();
  assert.equal(first.cached, false);
  assert.deepEqual(build(), { ...first, cached: true });
  assert.deepEqual(await increment(), { n: 1 });
  writeFileSync(base, '{"compilerOptions":{"unknownOption":true}}');
  fails(/Unknown compiler option 'unknownOption'/);
  rmSync(base);
  fails(/Cannot read file .*tsconfig\.base\.json/);
  writeFileSync(base, JSON.stringify(config));
  assert.deepEqual(build(), { ...first, cached: true });
  config.compilerOptions.noFallthroughCasesInSwitch = true;
  writeFileSync(base, JSON.stringify(config));
  assert.equal(build().cached, false);
  assert.equal(build().cached, true);

  writeFileSync(step, 'export const step = 2;');
  assert.deepEqual(await increment(), { n: 2 });
  const second = build();
  assert.equal(second.cached, true);
  assert.notEqual(second.code_hash, first.code_hash);
  assert.equal(build('--force').cached, false);
  assert.deepEqual(await increment(), { n: 2 });
  rmSync(step);
  fails(/Cannot find module .*step\.ts/);
});
