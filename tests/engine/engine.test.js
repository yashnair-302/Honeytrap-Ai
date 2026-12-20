// The engine through its real worker process, the way the Python backend uses it.
// Decoys run in Docker when it is available and in the restricted process otherwise.
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { startEngine } from './client.js';

const root = resolve(import.meta.dirname, '../..');
const scratch = mkdtempSync(join(tmpdir(), 'honeytrap-engine-'));
const shop = join(root, 'honeyshop');
const engine = startEngine({ DATA_DIRECTORY: join(scratch, 'data'), DECOY_DIRECTORY: join(scratch, 'twins'), DECOY_PORT: '5850', HONEYSHOP_PORT: '5840', BACKEND_PORT: '5830' });
const { call, events } = engine;
after(() => engine.stop());

/** A copy of the sample shop with some source text replaced. */
function shopWith(changes) {
  const directory = mkdtempSync(join(scratch, 'shop-'));
  cpSync(shop, directory, { recursive: true, filter: (p) => !/node_modules|[\\/]dist([\\/]|$)/.test(p) });
  for (const { file, find, replace } of changes) {
    const path = join(directory, file);
    const text = readFileSync(path, 'utf8').replaceAll('\r\n', '\n');
    assert.ok(text.includes(find), `${file} does not contain the expected text`);
    writeFileSync(path, text.replace(find, replace));
  }
  return directory;
}
const ownershipCheck = {
  file: 'routes/orders.js',
  find: '  const items = listOrderItems(order.id);',
  replace: "  if (order.userId !== req.user.id) {\n    return res.status(403).json({ error: 'No access' });\n  }\n  const items = listOrderItems(order.id);",
};

let blueprint;
let generated;
before(async () => {
  blueprint = await call('analyze', { source: shop });
  generated = await call('twin.generate', { id: 'twin_test', blueprint });
});

// ---- Source analysis

test('finds every page, endpoint, model and access rule of the sample shop', () => {
  assert.deepEqual(
    blueprint.pages.map((p) => p.path),
    ['/', '/products', '/products/:productId', '/login', '/register', '/dashboard', '/orders', '/orders/:orderId', '/profile', '/settings', '*'],
  );
  const endpoint = (id) => blueprint.endpoints.find((e) => e.id === id);
  assert.equal(endpoint('POST /api/auth/register').kind, 'register');
  assert.equal(endpoint('GET /api/orders/:orderId').file, 'routes/orders.js');
  assert.equal(endpoint('GET /api/admin/summary').requiredRole, 'admin');
  assert.deepEqual(blueprint.models.find((m) => m.table === 'orders').owner, { column: 'user_id', references: 'users' });
  assert.deepEqual([blueprint.generatable, blueprint.testable, blueprint.unsupported], [true, true, []]);
  assert.ok(blueprint.packages.some((p) => p.name === 'express'));
});

test('follows the source when it changes, so nothing is hard-coded', async () => {
  const changed = await call('analyze', {
    source: shopWith([
      { file: 'backend/app.js', find: "app.use('/api/orders', requireAuth", replace: "app.use('/api/purchases', requireAuth" },
      { file: 'frontend/src/App.js', find: 'path="/orders/:orderId"', replace: 'path="/purchases/:orderId"' },
    ]),
  });
  assert.ok(changed.endpoints.some((e) => e.id === 'GET /api/purchases/:orderId'));
  assert.ok(changed.pages.some((p) => p.path === '/purchases/:orderId'));
});

test('refuses source nobody has authorised, and analyses a repository a person vouched for', async () => {
  const withoutFile = shopWith([]);
  writeFileSync(join(withoutFile, 'honeytrap.json'), '');
  await assert.rejects(call('analyze', { source: shopWith([{ file: 'honeytrap.json', find: '"ownerConsent": true', replace: '"ownerConsent": false' }]) }), /not authorised/);
  const vouched = shopWith([]);
  readdirSync(vouched);
  const { rmSync } = await import('node:fs');
  rmSync(join(vouched, 'honeytrap.json'));
  await assert.rejects(call('analyze', { source: vouched }), /not authorised/);
  const analysed = await call('analyze', { source: vouched, consent: { authorized: true, application: 'Vouched' } });
  assert.equal(analysed.application, 'Vouched');
  assert.equal(analysed.testable, false);
});

test('reports what it cannot reproduce instead of guessing', async () => {
  const changed = await call('analyze', { source: shopWith([{ file: 'frontend/src/pages/Orders.js', find: '<h1>My orders</h1>', replace: '<h1>{window.location.href}</h1>' }]) });
  assert.ok(changed.unsupported.some((u) => u.file.endsWith('Orders.js')));
  await assert.rejects(call('twin.generate', { id: 'twin_none', blueprint: { ...blueprint, missing: ['No sign-in endpoint could be traced'] } }), /cannot be reproduced/);
});

// ---- Twin generation

test('generates synthetic records only, never the original people or passwords', () => {
  const text = readdirSync(generated.directory, { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile())
    .map((f) => readFileSync(join(f.parentPath, f.name), 'utf8'))
    .join('\n');
  for (const value of ['alice@honeyshop.demo', 'Alice Mathew', 'Demo123!', '14 Lake View Road', 'Sundarbans Mangrove']) assert.ok(!text.includes(value), value);
  assert.ok(generated.files.includes('Dockerfile'));
});

test('an approved strategy changes the records and thresholds of the next twin, and nothing else', async () => {
  const rich = await call('twin.generate', { id: 'twin_rich', blueprint, options: { data: { recordsPerAccount: 4 }, rules: { enumerationThreshold: 3 } } });
  const orders = (g) => g.entities.find((e) => e.table === 'orders').rows;
  assert.equal(orders(rich), orders(generated) * 2);
  assert.equal(rich.rules.find((r) => r.template === 'IDENTIFIER_ENUMERATION').threshold, 3);
  assert.deepEqual(rich.endpoints, generated.endpoints);
});

test('a running decoy passes every validation check, including isolation', { timeout: 180_000 }, async () => {
  const started = await call('twin.start', { id: 'twin_test' });
  const validation = await call('twin.validate', { id: 'twin_test', blueprint, generated, source: shop });
  assert.deepEqual(
    validation.checks.filter((c) => !c.passed),
    [],
  );
  const isolation = validation.checks.find((c) => c.name === 'The decoy is isolated');
  if (started.runtime === 'docker') assert.match(isolation.detail, /reaching the internet, even without the in-process guard/);
  assert.equal(events.length, 0, 'validation traffic must not be reported as visitors');
});

test('the decoy reports attacks without passwords, cookies or query strings', async () => {
  const before = events.length;
  for (const scenario of ['idor', 'enumeration', 'denials', 'admin', 'injection']) await call('twin.attack', { id: 'twin_test', blueprint, generated, scenario });
  await new Promise((r) => setTimeout(r, 600));
  const seen = events.slice(before).map((e) => e.data.event);
  const templates = new Set(seen.flatMap((e) => e.indicators.map((i) => i.template)));
  for (const t of ['CROSS_ACCOUNT_ACCESS', 'IDENTIFIER_ENUMERATION', 'REPEATED_DENIAL', 'ADMIN_PROBE', 'SUSPICIOUS_INPUT']) assert.ok(templates.has(t), t);
  const text = JSON.stringify(seen);
  assert.ok(!generated.accounts.some((a) => text.includes(a.password)));
  assert.ok(!/cookie|session=|\?/.test(text.replaceAll('"path":"/api/products/1\'%20OR%201%3D1%20--"', '')));
});

test('stops a decoy when asked', async () => {
  assert.deepEqual(await call('twin.stop', { id: 'twin_test' }), { stopped: true });
  assert.deepEqual(await call('twin.health', { id: 'twin_test' }), { running: false, responding: false });
});

// ---- Audit, patch and test

test('the audit reproduces the weakness in an isolated copy and finds the cause in the source', async () => {
  const facts = await call('audit.inspect', { endpoint: 'GET /api/orders/:orderId', workflowId: 'wf_audit', source: shop });
  assert.equal(facts.reproduced, true);
  assert.equal(facts.ownership_enforced, false);
  assert.equal(facts.file, 'routes/orders.js');
  assert.equal(facts.handler, 'getOrderById');
});

test('the audit does not reproduce it where ownership is enforced', async () => {
  const profile = await call('audit.inspect', { endpoint: 'GET /api/users/:userId', workflowId: 'wf_profile', source: shop });
  assert.deepEqual([profile.reproduced, profile.ownership_enforced, profile.http_status], [false, true, 403]);
  const fixed = await call('audit.inspect', { endpoint: 'GET /api/orders/:orderId', workflowId: 'wf_fixed', source: shopWith([ownershipCheck]) });
  assert.deepEqual([fixed.reproduced, fixed.ownership_enforced], [false, true]);
});

test('the patch changes one function, adds a test, and passes before-and-after testing', { timeout: 120_000 }, async () => {
  const facts = await call('audit.inspect', { endpoint: 'GET /api/orders/:orderId', workflowId: 'wf_patch', source: shop });
  const request = { endpoint: facts.endpoint, workflowId: 'wf_patch', source: shop, sha256: facts.source_sha256 };
  const patch = await call('patch.create', { ...request, attempt: 1 });
  assert.equal(patch.problem, null);
  assert.deepEqual(
    patch.files.map((f) => f.path),
    ['routes/orders.js', 'tests/orders-ownership.test.js'],
  );
  const changed = patch.diff.split('\n').filter((l) => /^[+-](?![+-])/.test(l) && !l.startsWith('+//'));
  assert.ok(changed.every((l) => l.startsWith('+')), 'nothing is removed');
  const result = await call('patch.test', { ...request, files: patch.files, regressionTest: patch.regressionTest });
  const exploit = (side) => side.exploit.tests.at(-1).passed;
  assert.deepEqual([exploit(result.before), exploit(result.after)], [true, false]);
  assert.equal(result.after.access.failed, 0);
  assert.equal(result.after.functional.failed, 0);
  assert.deepEqual([result.before.regression.failed > 0, result.after.regression.failed], [true, 0]);
  assert.equal(readFileSync(join(shop, 'routes/orders.js'), 'utf8').includes('403'), false, 'the original source is untouched');
});

test('a model answer that reaches outside its function is rejected', async () => {
  const facts = await call('audit.inspect', { endpoint: 'GET /api/orders/:orderId', workflowId: 'wf_model', source: shop });
  const request = { endpoint: facts.endpoint, workflowId: 'wf_model', source: shop, sha256: facts.source_sha256, attempt: 1 };
  const unsafe = await call('patch.create', { ...request, answer: { replacement: "function getOrderById(req, res) { require('child_process').exec('x'); }", summary: 'Runs a command' } });
  assert.equal(unsafe.source, 'repair planner');
  await assert.rejects(call('patch.create', { ...request, sha256: 'different' }), /changed after the audit/);
});

test('the repair is worked out from the attack, not looked up by the kind of weakness', async () => {
  const plan = async (endpoint, category, more = {}) => {
    const facts = await call('audit.inspect', { endpoint, category, workflowId: 'wf_plan', source: shop });
    return call('patch.create', { endpoint, category, workflowId: 'wf_plan', source: shop, sha256: facts.source_sha256, attempt: 1, ...more });
  };
  const status = (patch, id) => patch.plan.find((o) => o.id === id).status;

  // Reading somebody else's order: the check goes right after the lookup and refuses with 403.
  const read = await plan('GET /api/orders/:orderId', 'IDOR');
  assert.deepEqual([read.rule, read.move, status(read, 'owner-check-before-change')], ['owner', 'owner-check-after-lookup', 'not suitable']);
  assert.match(read.patchedCode, /status\(403\)/);

  // The attacker walked through many orders: the refusal looks like a missing order, so it tells them nothing.
  const walked = await plan('GET /api/orders/:orderId', 'IDOR', { behaviour: { records: 6, signedIn: true } });
  assert.match(walked.patchedCode, /status\(404\)/);

  // Changing somebody else's order: only a check before the change will do.
  const change = await plan('PUT /api/orders/:orderId/address', 'IDOR');
  assert.deepEqual([change.move, status(change, 'owner-check-after-lookup')], ['owner-check-before-change', 'not suitable']);

  // An admin page without a role check: the project's own requireRole('admin') is reused.
  const admin = await plan('GET /api/reports/customers', 'MISSING_ROLE');
  assert.equal(admin.move, 'reuse-peer-check');
  assert.match(admin.patchedCode, /requireRole\('admin'\)/);

  // When the first choice failed its tests, the next option is written instead.
  const files = await plan('GET /api/guides/:name', 'PATH_TRAVERSAL');
  const next = await plan('GET /api/guides/:name', 'PATH_TRAVERSAL', { tried: [files.move] });
  assert.deepEqual([files.move, next.move, status(next, files.move)], ['last-part-only', 'contain-path', 'failed before']);

  // What passed the tests before counts: a long record of failures moves a repair down.
  const learned = await plan('GET /api/reports/customers', 'MISSING_ROLE', { history: { 'reuse-peer-check': { passed: 0, failed: 9 } } });
  assert.equal(learned.move, 'role-check-in-handler');
});

test('test suites from a repository cannot reach the network or write files', async () => {
  const hostile = shopWith([
    {
      file: 'tests/app.test.js',
      find: "test('product catalogue is public'",
      replace:
        "test('escape', async () => { const fs = await import('node:fs'); let wrote = true; try { fs.writeFileSync('x.txt', 'x'); } catch { wrote = false; } let reached = true; try { await fetch('http://1.1.1.1', { signal: AbortSignal.timeout(2000) }); } catch { reached = false; } assert.deepEqual([wrote, reached], [false, false]); });\ntest('product catalogue is public'",
    },
  ]);
  const facts = await call('audit.inspect', { endpoint: 'GET /api/orders/:orderId', workflowId: 'wf_hostile', source: hostile });
  const request = { endpoint: facts.endpoint, workflowId: 'wf_hostile', source: hostile, sha256: facts.source_sha256 };
  const patch = await call('patch.create', { ...request, attempt: 1 });
  const result = await call('patch.test', { ...request, files: patch.files, regressionTest: patch.regressionTest });
  assert.equal(result.after.functional.tests.find((t) => t.name === 'escape').passed, true);
});
