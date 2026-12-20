// Attacks on a live decoy come from what it learned, not from the code reader.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { simulateLiveAttack } from '../../engine/src/twin/live-attacks.js';

const seen = [];
let server;
let base;
before(async () => {
  server = createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization ?? null, agent: req.headers['user-agent'], key: req.headers['x-validation-key'] ?? null });
    res.writeHead(req.url.includes('login') ? 401 : 200, { 'content-type': 'application/json' }).end('{}');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const learned = {
  signIn: 'POST /rest/user/login',
  templates: ['GET /rest/basket/:id', 'GET /rest/products/search', 'POST /rest/user/login'],
  baits: [
    { token: 'token-a', owned: [{ template: '/rest/basket/:id', id: '6' }] },
    { token: 'token-b', owned: [{ template: '/rest/basket/:id', id: '7' }] },
  ],
};

test('idor: the first bait account asks for its own record, then the other account’s, with its own session', async () => {
  seen.length = 0;
  const result = await simulateLiveAttack(base, learned, 'idor');
  assert.deepEqual(result.requests.map((r) => r.path), ['/rest/basket/6', '/rest/basket/7']);
  assert.ok(seen.every((s) => s.auth === 'Bearer token-a' && s.key === null && s.agent === 'honeytrap-simulated-attacker'));
});

test('injection, password guessing and refusal when nothing was learned', async () => {
  seen.length = 0;
  assert.match((await simulateLiveAttack(base, learned, 'injection')).requests[0].path, /^\/rest\/products\/search\?q=/);
  assert.equal((await simulateLiveAttack(base, learned, 'denials')).requests.filter((r) => r.status === 401).length, 4);
  await assert.rejects(simulateLiveAttack(base, { ...learned, baits: [] }, 'idor'), /no bait account with another account’s record/);
  await assert.rejects(simulateLiveAttack(base, learned, 'traversal'), /live decoy can be attacked with/);
});
