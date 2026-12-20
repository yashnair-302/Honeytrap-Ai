// The gateway that protects a hosted copy, and the pieces of the OWASP ZAP scan.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { after, test } from 'node:test';
import { createGateway } from '../../infrastructure/gateway.js';
import { openApi, readReport } from '../../engine/src/verification/zap.js';

const SECRET = 'origin-secret';
const seen = [];
const platform = createServer((req, res) => {
  seen.push({ url: req.url, headers: req.headers });
  res.end('dashboard');
}).on('upgrade', (req, socket) => {
  seen.push({ url: req.url, headers: req.headers });
  const accept = createHash('sha1').update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ${accept}\r\n\r\nhello`);
});
await new Promise((r) => platform.listen(5895, '127.0.0.1', r));
const servers = createGateway({ password: 'a-long-password', originSecret: SECRET, sites: { dashboard: { port: 5896, target: 5895, url: 'http://d' }, decoy: { port: 5897, target: 5895, url: 'http://x' } } });
after(() => [platform, ...servers].forEach((s) => (s.close(), s.closeAllConnections())));
const visit = (path, options = {}) => fetch(`http://127.0.0.1:5896${path}`, { redirect: 'manual', ...options, headers: { 'x-origin-secret': SECRET, ...options.headers } });

function upgrade(port, path, headers) {
  return new Promise((resolve) => {
    let text = '';
    const socket = connect(port, '127.0.0.1', () => socket.write([`GET ${path} HTTP/1.1`, 'host: x', 'upgrade: websocket', 'connection: Upgrade', 'sec-websocket-key: dGVzdA==', 'sec-websocket-version: 13', ...headers, '', ''].join('\r\n')));
    const done = () => (socket.destroy(), resolve(text));
    socket.on('data', (d) => {
      text += d;
      if (text.includes('hello') || text.includes('401')) done();
    });
    socket.on('close', done);
  });
}

test('the gateway asks for the password and hides its own cookie from the platform', async () => {
  assert.equal((await visit('/')).status, 401);
  assert.equal((await fetch('http://127.0.0.1:5896/')).status, 403, 'only the HTTPS server in front may connect');
  const wrong = await visit('/__login', { method: 'POST', body: 'password=no&next=/' });
  assert.equal(wrong.status, 401);
  const login = await visit('/__login', { method: 'POST', body: 'password=a-long-password&next=//evil.example' });
  assert.equal(login.headers.get('location'), '/', 'it never redirects to another site');
  const cookie = login.headers.getSetCookie()[0].split(';')[0];
  assert.equal(await (await visit('/', { headers: { cookie: `${cookie}; honeytrap_session=mine` } })).text(), 'dashboard');
  assert.equal(seen.at(-1).headers.cookie, 'honeytrap_session=mine');
  assert.equal(seen.at(-1).headers['x-origin-secret'], undefined);
});

test('live updates pass through only for people who are signed in', async () => {
  const login = await visit('/__login', { method: 'POST', body: 'password=a-long-password&next=/' });
  const cookie = `cookie: ${login.headers.getSetCookie()[0].split(';')[0]}; honeytrap_session=mine`;
  const secret = `x-origin-secret: ${SECRET}`;
  assert.match(await upgrade(5896, '/api/ws', [cookie, secret]), /101 Switching Protocols[\s\S]*hello/);
  assert.equal(seen.at(-1).headers.cookie, 'honeytrap_session=mine');
  for (const [port, path, headers] of [[5896, '/api/ws', [secret]], [5896, '/api/ws', [cookie]], [5896, '/other', [cookie, secret]], [5897, '/api/ws', [cookie, secret]]])
    assert.match(await upgrade(port, path, headers), /401/);
});

test('ZAP is told exactly which requests exist', () => {
  const document = openApi('Shop', [
    { method: 'GET', path: '/api/orders/:orderId', bodyFields: [], kind: 'read' },
    { method: 'POST', path: '/api/auth/login', bodyFields: ['email', 'password'], kind: 'login' },
    { method: 'POST', path: '/api/auth/logout', bodyFields: [], kind: 'logout' },
  ]);
  assert.deepEqual(Object.keys(document.paths), ['/api/orders/{orderId}', '/api/auth/login']);
  assert.equal(document.paths['/api/orders/{orderId}'].get.parameters[0].name, 'orderId');
  assert.deepEqual(document.servers, [{ url: 'http://target:8080' }]);
});

test('a ZAP report becomes findings, without the purely informational ones', () => {
  const found = readReport({ site: [{ alerts: [{ alert: 'SQL Injection', riskcode: '3', cweid: '89', count: '2', solution: '<p>Use parameters</p>', instances: [{ uri: 'http://target:8080/api/x' }] }, { alert: 'Note', riskcode: '0', cweid: '-1' }] }] });
  assert.deepEqual(found, [{ rule: 'SQL Injection', severity: 'HIGH', file: '/api/x', line: 0, message: 'SQL Injection. Use parameters', cwe: 'CWE-89', count: 2 }]);
});
