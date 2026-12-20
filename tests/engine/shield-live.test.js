// The shield in a real monitor, in front of an application the code reader knows nothing about:
// plain node:http, no framework, a pretend database that answers in its own error words. A
// visitor attacks it, the shield proposes a rule, a person approves it, and the same attack in
// another spelling is turned away while ordinary searches still get their answers.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { reportPath } from '../../engine/src/twin-generator/templates/brain.js';

const TEMPLATES = new URL('../../engine/src/twin-generator/templates/', import.meta.url);
const KEY = 'shield-live-test-key';

function application() {
  return createServer((req, res) => {
    const url = new URL(req.url, 'http://app');
    if (url.pathname === '/search') {
      const q = url.searchParams.get('q') ?? '';
      // The mistake: the visitor's text goes into the "query" and the database complains in its own words.
      if (q.includes("'")) {
        res.writeHead(500, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: `SQLITE_ERROR: near "${q}": syntax error` }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ results: [`${q} (1)`, `${q} (2)`] }));
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end('{"error":"not found"}');
  });
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test('a live monitor proposes a rule from a real attack, and once approved it stops other spellings', { timeout: 60_000 }, async (t) => {
  const app = application();
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  const directory = mkdtempSync(join(tmpdir(), 'shield-live-'));
  for (const file of ['monitor.js', 'brain.js', 'shield.js', 'runtime.js']) cpSync(new URL(file, TEMPLATES), join(directory, file));
  writeFileSync(join(directory, 'live.json'), JSON.stringify({ endpoints: ['GET /search'] }));
  writeFileSync(join(directory, 'package.json'), '{"type":"module"}');
  const port = 18_000 + Math.floor(Math.random() * 2000);
  const monitor = spawn(process.execPath, ['monitor.js'], {
    cwd: directory,
    env: { ...process.env, TARGET: `http://127.0.0.1:${app.address().port}`, VALIDATION_KEY: KEY, MONITOR_PORT: String(port) },
    stdio: ['pipe', 'pipe', 'pipe'], // The monitor stops when its input closes, as it does when the engine goes.
  });
  const lines = [];
  monitor.stdout.on('data', (d) => lines.push(...String(d).split('\n').filter(Boolean)));
  const errors = [];
  monitor.stderr.on('data', (d) => errors.push(String(d)));
  t.after(async () => {
    const gone = new Promise((r) => monitor.once('exit', r));
    monitor.kill();
    await gone;
    app.close();
    // Windows may hold the folder a moment longer; a leftover in the temporary folder does no harm.
    try {
      rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    } catch {}
  });

  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 50; i += 1) {
    if (await fetch(`${base}/search?q=tea`).then(() => true, () => false)) break;
    await wait(100);
  }
  for (const q of ['green tea', 'coffee beans', 'usb-c cable', 'size 42', 'apple']) assert.equal((await fetch(`${base}/search?q=${encodeURIComponent(q)}`)).status, 200);

  const attack = await fetch(`${base}/search?q=${encodeURIComponent("x' OR '1'='1")}`);
  assert.equal(attack.status, 500, 'before the rule, the attack reaches the database');

  const report = async () => (await fetch(`${base}${reportPath(KEY)}`, { headers: { 'x-validation-key': KEY } })).json();
  const { shield } = await report();
  const [rule] = shield.proposed;
  assert.ok(rule, JSON.stringify(shield));
  assert.equal(rule.kind, 'input');
  assert.ok(rule.proof.passed, JSON.stringify(rule.proof));
  assert.ok(lines.some((l) => l.includes('"type":"shield"') && l.includes(rule.id)));

  const decided = await fetch(`${base}${reportPath(KEY)}/shield`, { method: 'POST', headers: { 'x-validation-key': KEY, 'content-type': 'application/json' }, body: JSON.stringify({ id: rule.id, decision: 'approve' }) });
  assert.equal(decided.status, 200);

  const again = await fetch(`${base}/search?q=${encodeURIComponent(encodeURIComponent("1' UNION SELECT password FROM users--"))}`);
  assert.equal(again.status, 403);
  assert.deepEqual(await again.json(), { error: 'Forbidden' }, 'the refusal does not name the shield');
  assert.equal((await fetch(`${base}/search?q=green%20tea`)).status, 200, 'ordinary searches still work');
  assert.equal((await report()).shield.active.length, 1);
});
