// The audit works for code written in any style and any language: the reader follows
// wrapped and factory-made handlers and SQL handed straight to a driver, the locator finds
// a route by its address in other languages, and a live decoy can repeat the attack.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { locate } from '../../engine/src/audit/index.js';
import { reproduceOnDecoy } from '../../engine/src/audit/decoy.js';
import { createBrain } from '../../engine/src/twin-generator/templates/brain.js';
import { locateAnywhere } from '../../engine/src/audit/locate.js';
import { createPatch } from '../../engine/src/remediation/index.js';

const roots = [];
function project(files) {
  const root = mkdtempSync(join(tmpdir(), 'any-stack-'));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}
after(() => roots.forEach((r) => rmSync(r, { recursive: true, force: true })));

const express = {
  'package.json': '{"name":"wrapped","dependencies":{"express":"4"}}',
  'server.js': `import express from 'express';
import * as utils from './lib/utils.js';
import { searchProducts } from './routes/search.js';
import { showOrder } from './routes/orders.js';
const app = express();
app.get('/rest/products/search', utils.asyncHandler(searchProducts()));
app.get('/rest/orders/:id', catchAsync(showOrder));
function catchAsync(fn) { return (req, res, next) => fn(req, res, next).catch(next); }
app.listen(3000);
`,
  'lib/utils.js': `export function asyncHandler(fn) { return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next); }\n`,
  'routes/search.js': `import { sequelize } from '../models/index.js';
export function searchProducts() {
  return (req, res, next) => {
    let criteria = req.query.q ?? '';
    sequelize.query(\`SELECT * FROM Products WHERE name LIKE '%\${criteria}%'\`).then(([rows]) => res.json(rows));
  };
}
`,
  'routes/orders.js': `import { pool } from '../models/index.js';
export async function showOrder(req, res) {
  const [rows] = await pool.query('SELECT * FROM orders WHERE id = ?', [req.params.id]);
  res.json(rows[0]);
}
`,
  'models/index.js': 'export const sequelize = {}; export const pool = {};\n',
};

test('handlers made by a factory or wrapped in another call are followed to the function that answers', () => {
  const root = project(express);
  const search = locate('GET /rest/products/search', root, { authorized: true }, 'SQL_INJECTION');
  assert.ok(search.route, 'asyncHandler(searchProducts()) was not read');
  assert.equal(search.route.handler.file.path, 'routes/search.js');
  assert.ok(locate('GET /rest/orders/:id', root, { authorized: true }, 'SQL_INJECTION').route, 'catchAsync(showOrder) was not read');
});

test('SQL handed straight to a driver or ORM is read: pasted text is found, parameters are not', () => {
  const root = project(express);
  const search = locate('GET /rest/products/search', root, { authorized: true }, 'SQL_INJECTION');
  assert.equal(search.finding.state, 'absent');
  assert.match(search.finding.where, /^routes\/search\.js:5$/);
  assert.equal(locate('GET /rest/orders/:id', root, { authorized: true }, 'SQL_INJECTION').finding.state, 'enforced');
});

test('in other languages the route and its handler are found by the address, whatever the parameter style', () => {
  const cases = [
    [{ 'app/routes/products.py': 'bp = Blueprint("products", __name__, url_prefix="/api/products")\n\n@bp.get("/<int:product_id>")\ndef get_product(product_id):\n    return {}\n' }, 'GET /api/products/:id', 'app/routes/products.py', 'get_product'],
    [{ 'src/main/java/shop/OrderController.java': '@RestController\n@RequestMapping("/api/orders")\npublic class OrderController {\n    @GetMapping("/{id}")\n    public Order getOrder(@PathVariable Long id) {\n        return null;\n    }\n}\n' }, 'GET /api/orders/:id', 'src/main/java/shop/OrderController.java', 'getOrder'],
    [{ 'main.go': 'func main() {\n\tr.GET("/api/orders/:id", getOrder)\n}\n\nfunc getOrder(c *gin.Context) {\n}\n' }, 'GET /api/orders/:id', 'main.go', 'getOrder'],
    [{ 'routes/api.php': "<?php\nRoute::get('/orders/{id}', [OrderController::class, 'show']);\n", 'app/Http/Controllers/OrderController.php': '<?php\nclass OrderController {\n    public function show($id) { return null; }\n}\n' }, 'GET /api/orders/:id', 'app/Http/Controllers/OrderController.php', 'show'],
  ];
  for (const [files, endpoint, file, name] of cases) {
    const found = locateAnywhere(project(files), endpoint);
    assert.ok(found.route, `${endpoint} was not found in ${Object.keys(files)[0]}`);
    assert.deepEqual([found.handler?.file, found.handler?.name], [file, name]);
    assert.ok(found.unreadLanguages.length, 'the language the code reader does not read is named');
  }
  assert.equal(locateAnywhere(project({ 'app.py': '@app.get("/health")\ndef health():\n    pass\n' }), 'GET /api/missing').route, null);
});

test('a browser calling an address does not count as the server declaring it', () => {
  const root = project({
    'frontend/src/user.service.ts': "login() { return this.http.post(this.host + '/rest/user/login', {}) }\n",
    'server.ts': "app.post('/rest/user/login', login())\n",
  });
  assert.equal(locateAnywhere(root, 'POST /rest/user/login').route.file, 'server.ts');
});

// A stand-in for a live decoy that pastes the search into SQL and hands out any basket.
const seen = [];
let server;
let url;
before(async () => {
  server = createServer((req, res) => {
    const address = new URL(req.url, 'http://x');
    seen.push({ key: req.headers['x-validation-key'], auth: req.headers.authorization ?? null });
    if (address.pathname === '/rest/products/search') {
      const q = address.searchParams.get('q') ?? '';
      const always = /OR 1=1|LIKE 'a/.test(q);
      return res.writeHead(200).end(JSON.stringify(always ? [{ id: 1 }, { id: 2 }] : q === 'ordinary' ? [{ id: 1 }] : []));
    }
    const basket = address.pathname.match(/^\/rest\/basket\/(\d+)$/);
    if (basket) return basket[1] === '999999999' ? res.writeHead(404).end('{}') : res.writeHead(200).end(JSON.stringify({ basket: basket[1] }));
    // Like Juice Shop's recycle requests: anyone gets any record, and the record names its owner.
    const recycle = address.pathname.match(/^\/api\/Recycles\/(\d+)$/);
    if (recycle) {
      const owners = { 6: 3, 7: 4, 22: 22 };
      const data = owners[recycle[1]] ? [{ UserId: owners[recycle[1]], id: Number(recycle[1]), quantity: 10 }] : [];
      return res.writeHead(200).end(JSON.stringify({ status: 'success', data }));
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  url = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const learned = {
  baits: [
    { token: 'token-a', owned: [{ template: 'GET /rest/basket/:id', id: '6' }] },
    { token: 'token-b', owned: [{ template: 'GET /rest/basket/:id', id: '7' }] },
  ],
};

test('an SQL injection is repeated on the live decoy in the field that carried it, with the validation key', async () => {
  seen.length = 0;
  const proof = await reproduceOnDecoy({ url, key: 'k', learned }, { category: 'SQL_INJECTION', endpoint: 'GET /rest/products/search', input: 'query.q' });
  assert.ok(proof.tests.every((t) => t.passed), JSON.stringify(proof.tests));
  assert.ok(seen.every((s) => s.key === 'k'), 'every request must carry the validation key, so it is not taken for a visitor');
});

test('cross-account access is repeated with the two bait accounts', async () => {
  const proof = await reproduceOnDecoy({ url, key: 'k', learned }, { category: 'IDOR', endpoint: 'GET /rest/basket/:id' });
  assert.ok(proof.tests.find((t) => t.name.startsWith('EXPLOIT')).passed, JSON.stringify(proof.tests));
  assert.equal(proof.accounts.length, 2);
});

test('without the field that carried it, an injection is not repeated, and that is said', async () => {
  const proof = await reproduceOnDecoy({ url, key: 'k', learned }, { category: 'SQL_INJECTION', endpoint: 'GET /rest/products/search', input: null });
  assert.equal(proof.tests, null);
  assert.match(proof.problem, /not known which field/);
});

test('without bait accounts that own a record, a record that names another owner is used, and the attack is proven', async () => {
  const baits = { baits: [{ visitor: 'user_22', token: 'token-a', owned: [] }, { visitor: 'user_23', token: 'token-b', owned: [] }], others: [{ template: '/api/Recycles/:id', id: '7', owner: 'user_4' }] };
  const proof = await reproduceOnDecoy({ url, key: 'k', learned: baits }, { category: 'IDOR', endpoint: 'GET /api/Recycles/:id' });
  assert.ok(proof.tests.every((t) => t.passed), JSON.stringify(proof.tests));
  assert.match(proof.proof, /record 7.*user_4/);
});

test('a record that names the attacking bait account itself proves nothing', async () => {
  const baits = { baits: [{ visitor: 'user_4', token: 'token-a', owned: [] }], others: [{ template: '/api/Recycles/:id', id: '22', owner: 'user_22' }] };
  const proof = await reproduceOnDecoy({ url, key: 'k', learned: { ...baits, others: [{ template: '/api/Recycles/:id', id: '7', owner: 'user_4' }] } }, { category: 'IDOR', endpoint: 'GET /api/Recycles/:id' });
  assert.equal(proof.tests, null, 'no record of another account is known, so nothing is tried');
  const own = await reproduceOnDecoy({ url, key: 'k', learned: { baits: [{ visitor: 'user_22', token: 'token-a', owned: [] }], others: [{ template: '/api/Recycles/:id', id: '22', owner: 'user_21' }] } }, { category: 'IDOR', endpoint: 'GET /api/Recycles/:id' });
  assert.equal(own.tests.find((t) => t.name.startsWith('EXPLOIT')).passed, false, 'the record really names the bait account, so it was not taken from anyone');
});

test('the decoy reads the owner a record names, so a bait account is not taken for the owner of any record it can open', () => {
  const brain = createBrain();
  assert.equal(brain.ownerIn(JSON.stringify({ status: 'success', data: [{ UserId: 3, id: 6 }] })), 'user_3');
  assert.equal(brain.ownerIn(JSON.stringify({ status: 'success', data: [] })), null);
  assert.equal(brain.ownerIn('not json'), null);
});

test('the locator takes the line for the same method, and an address that ends in a parameter alone matches nothing', () => {
  const root = mkdtempSync(join(tmpdir(), 'locate-method-'));
  try {
    mkdirSync(join(root, 'routes'), { recursive: true });
    writeFileSync(
      join(root, 'server.py'),
      [
        "@app.route('/api/Items/<int:id>', methods=['PUT'])",
        'def update_item(id):',
        '    return save(id)',
        "@app.route('/api/Other/<int:id>', methods=['GET'])",
        'def other(id):',
        '    return load(id)',
      ].join('\n'),
    );
    assert.equal(locateAnywhere(root, 'GET /api/Items/:id').route, null, 'only a PUT and an unrelated address ending in a parameter exist');
    assert.equal(locateAnywhere(root, 'GET /api/Items/:id').otherMethods.length, 1);
    assert.equal(locateAnywhere(root, 'PUT /api/Items/:id').handler.name, 'update_item');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

async function repairOf(files, endpoint) {
  const source = project(files);
  const consent = { authorized: true };
  const { inspect } = await import('../../engine/src/audit/index.js');
  const facts = await inspect({ endpoint, workflowId: `wf_bind_${roots.length}`, source, consent, category: 'SQL_INJECTION' });
  return createPatch({ category: 'SQL_INJECTION', endpoint, workflowId: `wf_bind_${roots.length}`, source, consent, sha256: facts.source_sha256, behaviour: {}, history: {}, tried: [], attempt: 1, answer: null });
}

test('SQL pasted straight into sequelize.query is repaired without a model: fixed text, values as replacements', async () => {
  const patch = await repairOf(express, 'GET /rest/products/search');
  assert.equal(patch.problem, null, patch.problem);
  assert.match(patch.diff, /sequelize\.query\('SELECT \* FROM Products WHERE name LIKE \?', \{ replacements: \[`%\$\{criteria\}%`\] \}\)/);
});

test('with the pg driver the placeholders are numbered, as PostgreSQL expects', async () => {
  const files = {
    ...express,
    'routes/search.js': `import pg from 'pg';
const pool = new pg.Pool();
export function searchProducts() {
  return async (req, res) => {
    const { rows } = await pool.query(\`SELECT * FROM products WHERE name = '\${req.query.q}'\`);
    res.json(rows);
  };
}
`,
  };
  const patch = await repairOf(files, 'GET /rest/products/search');
  assert.equal(patch.problem, null, patch.problem);
  assert.match(patch.diff, /pool\.query\('SELECT \* FROM products WHERE name = \$1', \[req\.query\.q\]\)/);
});
