// Functional tests for HoneyShop. They describe legitimate behaviour only, so
// they must pass both before and after any security patch.
// Set BASE_URL to test a running copy; otherwise the app starts in memory.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

let base = process.env.BASE_URL;
let server;

before(async () => {
  if (base) return;
  process.env.DATABASE_PATH = ':memory:';
  const { app } = await import('../backend/app.js');
  await new Promise((resolve) => { server = app.listen(0, '127.0.0.1', resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

async function login(email, password = 'Demo123!') {
  const res = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  return { status: res.status, cookie: res.headers.get('set-cookie')?.split(';')[0], body: await res.json() };
}
const get = (path, cookie) => fetch(base + path, { headers: cookie ? { cookie } : {} });

test('product catalogue is public', async () => {
  const { products } = await (await get('/api/products')).json();
  assert.ok(products.length >= 8);
  const one = await (await get(`/api/products/${products[0].id}`)).json();
  assert.equal(one.product.id, products[0].id);
});

test('login rejects a wrong password', async () => {
  assert.equal((await login('alice@honeyshop.demo', 'nope')).status, 401);
});

test('login never returns the password hash', async () => {
  const { body } = await login('alice@honeyshop.demo');
  assert.equal(body.user.id, 'user_001');
  assert.equal(JSON.stringify(body).includes('assword'), false);
});

test('a new customer can register, sign in and see no orders yet', async () => {
  const email = `new-${process.pid}-${Math.round(performance.now())}@honeyshop.demo`;
  const register = (body) => fetch(`${base}/api/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  assert.equal((await register({ name: 'New Customer', email, password: 'short' })).status, 400);
  const res = await register({ name: 'New Customer', email, password: 'Synthetic-1' });
  assert.equal(res.status, 201);
  const { user } = await res.json();
  assert.equal(user.role, 'customer');
  assert.equal((await register({ name: 'Again', email, password: 'Synthetic-1' })).status, 409);
  const { status, cookie } = await login(email, 'Synthetic-1');
  assert.equal(status, 200);
  assert.deepEqual((await (await get('/api/orders', cookie)).json()).orders, []);
});

test('order list contains only the signed-in user\'s orders', async () => {
  const { cookie } = await login('alice@honeyshop.demo');
  const { orders } = await (await get('/api/orders', cookie)).json();
  assert.deepEqual([...new Set(orders.map((o) => o.userId))], ['user_001']);
});

test('order details include line items', async () => {
  const { cookie } = await login('bob@honeyshop.demo');
  const { order, items } = await (await get('/api/orders/order_202', cookie)).json();
  assert.equal(order.total, items.reduce((sum, i) => sum + i.quantity * i.unitPrice, 0));
});

test('missing orders return 404', async () => {
  const { cookie } = await login('alice@honeyshop.demo');
  assert.equal((await get('/api/orders/order_999', cookie)).status, 404);
});

test('settings can be updated and read back', async () => {
  const { cookie, body } = await login('alice@honeyshop.demo');
  const { phone, address } = body.user;
  const save = (value) => fetch(`${base}/api/account/settings`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json', cookie },
    body: JSON.stringify({ phone: value, address, marketingOptIn: true }),
  });
  assert.equal((await save('+91 90000 00111')).status, 200);
  assert.equal((await (await get('/api/auth/me', cookie)).json()).user.phone, '+91 90000 00111');
  await save(phone);
});

test('products can be searched by name', async () => {
  const { products } = await (await get('/api/products?search=acacia')).json();
  assert.deepEqual(products.map((p) => p.name), ['Kashmir White Acacia']);
  assert.deepEqual((await (await get('/api/products?search=nothing-like-it')).json()).products, []);
});

test('a customer can change the delivery address of an order', async () => {
  const { cookie } = await login('alice@honeyshop.demo');
  const { order: before } = await (await get('/api/orders/order_101', cookie)).json();
  const change = (address) => fetch(`${base}/api/orders/order_101/address`, { method: 'PUT', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ address }) });
  assert.equal((await change('')).status, 400);
  assert.equal((await (await change('5 New Street, Kochi')).json()).order.shippingAddress, '5 New Street, Kochi');
  await change(before.shippingAddress);
});

test('the customer report lists every customer for an administrator', async () => {
  const { cookie } = await login('admin@honeyshop.demo');
  const { customers } = await (await get('/api/reports/customers', cookie)).json();
  assert.ok(customers.length >= 4);
  assert.equal(JSON.stringify(customers).includes('assword'), false);
});

test('guides can be downloaded', async () => {
  const res = await get('/api/guides/storing-honey.txt');
  assert.equal(res.status, 200);
  assert.match(await res.text(), /room temperature/);
  assert.equal((await get('/api/guides/no-such-guide.txt')).status, 404);
});

test('admin summary is limited to admins', async () => {
  const alice = await login('alice@honeyshop.demo');
  const admin = await login('admin@honeyshop.demo');
  assert.equal((await get('/api/admin/summary', alice.cookie)).status, 403);
  assert.equal((await get('/api/admin/summary', admin.cookie)).status, 200);
});
