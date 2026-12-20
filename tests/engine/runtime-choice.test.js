// Where written decoys run as processes, a live decoy (the application itself, any stack) may still use Docker.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';

const root = mkdtempSync(join(tmpdir(), 'runtime-choice-'));
const written = join(root, 'twin_written');
const live = join(root, 'twin_live');
for (const folder of [written, live]) mkdirSync(folder);
writeFileSync(join(live, 'live.json'), '{}');
after(() => rmSync(root, { recursive: true, force: true }));

const runtimes = pathToFileURL(join(import.meta.dirname, '../../engine/src/twin/runtimes.js')).href;
const choose = (env) =>
  JSON.parse(
    execFileSync(process.execPath, ['--input-type=module', '--eval', `const { chooseRuntime } = await import(${JSON.stringify(runtimes)}); const out = {}; for (const d of ${JSON.stringify([written, live])}) out[d] = (await chooseRuntime(d)).name; console.log(JSON.stringify(out));`], {
      env: { ...process.env, DATA_DIRECTORY: join(root, 'data'), ...env },
    }).toString(),
  );

test('with TWIN_RUNTIME=process, live decoys stay off Docker unless LIVE_DECOYS=docker', () => {
  assert.deepEqual(choose({ TWIN_RUNTIME: 'process', LIVE_DECOYS: '' }), { [written]: 'process', [live]: 'process' });
  assert.deepEqual(choose({ TWIN_RUNTIME: 'process', LIVE_DECOYS: 'docker' }), { [written]: 'process', [live]: 'docker' });
});
