// Monitor for a live decoy: the application itself, started in isolation with no way out.
// This file is the plumbing — it carries requests to the application and back, explores the
// application once at the start, and makes bait accounts. What it knows and what it decides
// about each visit lives in brain.js, which is tested on its own.
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, request as send } from 'node:http';
import { connect } from 'node:net';
import { createBrain, reportPath } from './brain.js';
import { createShield } from './shield.js';

const settings = JSON.parse(readFileSync(new URL('./live.json', import.meta.url), 'utf8'));
const target = new URL(process.env.TARGET);
const KEY = process.env.VALIDATION_KEY || null;
// Nothing a visitor can reach may hint at what this really is: the report address is derived
// from the validation key, so it is unguessable and says nothing, and the bait accounts and
// the learning crawl look like ordinary use of the application.
const REPORT_PATH = KEY ? reportPath(KEY) : null;
const MAIL_DOMAIN = process.env.BAIT_MAIL_DOMAIN || 'example.com';
const USER_AGENT =
  process.env.LEARNING_USER_AGENT ||
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36';
const brain = createBrain(settings);
// Rules a person approved earlier come with the settings; new ones are proposed as attacks arrive.
const shield = createShield(brain, { active: settings.shield ?? [] });
const emit = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
const parse = (text) => {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
};

function report(request, result, status) {
  if (!result.template && !result.indicators.length) return;
  emit({
    type: 'event',
    event: {
      event_id: `evt_${randomUUID().slice(0, 12)}`,
      timestamp: new Date().toISOString(),
      method: request.method,
      path: request.pathname.slice(0, 200),
      endpoint: result.template && (result.known || status < 404) ? `${request.method} ${result.template}`.slice(0, 200) : null,
      source_ip: request.ip,
      user_agent: String(request.userAgent ?? '').slice(0, 160),
      actor: request.visitor,
      target_resource: result.id !== null ? String(result.id).slice(0, 120) : null,
      expected_owner: result.owner,
      http_status: status,
      indicators: result.indicators.slice(0, 10),
      ...(request.validation && { validation: true }),
    },
  });
}

/** Sends one request to the application. Compression is turned off so the answer can be read. */
function forward(method, path, headers, body) {
  return new Promise((resolve, reject) => {
    const outgoing = { ...headers, host: target.host };
    delete outgoing['accept-encoding'];
    delete outgoing['x-validation-key'];
    if (body.length) outgoing['content-length'] = String(body.length);
    const call = send({ host: target.hostname, port: target.port, method, path, headers: outgoing, timeout: 30_000 }, (answer) => {
      const chunks = [];
      answer.on('data', (c) => chunks.push(c));
      answer.on('end', () => resolve({ status: answer.statusCode, headers: answer.headers, body: Buffer.concat(chunks) }));
      answer.on('error', reject);
    });
    call.on('timeout', () => call.destroy(new Error('The application did not answer in time')));
    call.on('error', reject);
    call.end(body);
  });
}

const server = createServer(async (req, res) => {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 2_000_000) return req.destroy();
    chunks.push(chunk);
  }
  const body = Buffer.concat(chunks);
  let pathname = '/';
  try {
    ({ pathname } = new URL(req.url, 'http://decoy'));
  } catch {
    /* A malformed address is passed on as it is. */
  }
  const validation = Boolean(KEY) && req.headers['x-validation-key'] === KEY;
  if (validation && pathname === REPORT_PATH) {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ...brain.summary(), shield: shield.summary() }));
  }
  // For the platform's simulated attacks only: the bait accounts' sessions and the records each is known to own.
  if (validation && pathname === `${REPORT_PATH}/baits`) {
    const { baits, ownerOf } = brain.state;
    const owned = (visitor) => [...ownerOf.entries()].filter(([, who]) => who === visitor).map(([key]) => ({ template: key.slice(0, key.lastIndexOf('|')), id: key.slice(key.lastIndexOf('|') + 1) }));
    // Records the decoy knows belong to an account that is not a bait, because their own answers name it.
    const bait = new Set(baits.map((b) => b.visitor));
    const others = [...ownerOf.entries()].filter(([, who]) => who && !bait.has(who)).slice(0, 40).map(([key, owner]) => ({ template: key.slice(0, key.lastIndexOf('|')), id: key.slice(key.lastIndexOf('|') + 1), owner }));
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ signIn: brain.summary().signIn, baits: baits.map((b) => ({ visitor: b.visitor, token: b.token, owned: owned(b.visitor).slice(0, 20) })), others, templates: [...brain.state.surface.keys()].slice(0, 200) }));
  }
  // A person decides about a rule through the platform, which holds the validation key.
  if (validation && pathname === `${REPORT_PATH}/shield` && req.method === 'POST') {
    const { id, decision } = parse(body.toString('utf8')) ?? {};
    const done = decision === 'approve' ? shield.approve(String(id)) : shield.withdraw(String(id));
    res.writeHead(done ? 200 : 409, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ done, shield: shield.summary() }));
  }
  const ip = req.socket.remoteAddress;
  if (!validation) {
    const stopped = shield.check({ method: req.method, pathname, url: req.url, sentText: body.toString('utf8'), visitor: brain.visitorOf(req.headers), ip });
    if (stopped) {
      // The same plain refusal an application gives, so the shield does not announce itself.
      emit({ type: 'shield', rule: stopped.rule.id, reason: stopped.reason, method: req.method, path: pathname.slice(0, 200) });
      res.writeHead(403, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Forbidden' }));
    }
  }
  let answer;
  try {
    answer = await forward(req.method, req.url, req.headers, body);
  } catch {
    res.writeHead(502, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ error: 'Something went wrong' }));
  }
  const sentText = body.toString('utf8');
  const contentType = String(answer.headers['content-type'] ?? '');
  // The body is read for judging only; nothing of it is reported, and it is never stored.
  const readable = /json|html|text|xml/i.test(contentType) && answer.body.length < 2_000_000;
  const seenText = readable ? answer.body.toString('utf8') : '';
  const answerText = /json/i.test(contentType) ? seenText : '';
  const visitor = brain.learnSignIn(req.method, pathname, sentText, answer.status, answer.headers, answerText) ?? brain.visitorOf(req.headers);
  const { template, id } = brain.templateOf(pathname);
  brain.learnOwnership(visitor, req.method, template, id, answer.status, answerText);
  const request = { method: req.method, pathname, url: req.url, sentText, visitor, ip, userAgent: req.headers['user-agent'], validation };
  const seen = { text: seenText, contentType, bytes: answer.body.length, location: answer.headers.location ?? null };
  const judged = brain.judge({ ...request, status: answer.status, answer: seen });
  report(request, judged, answer.status);
  // The decoy's own learning crawl and the validation checks are not visitors, so they teach the shield nothing.
  if (!validation) {
    shield.answered({ ...request, at: Date.now() }, answer.status);
    const sample = shield.learn({ method: req.method, pathname, url: req.url, sentText, visitor, ip, status: answer.status }, judged.indicators);
    const proposed = shield.propose(sample);
    if (proposed) emit({ type: 'shield', proposed: proposed.id, kind: proposed.kind, passed: proposed.proof.passed });
  }
  const headers = { ...answer.headers };
  delete headers['transfer-encoding'];
  headers['content-length'] = String(answer.body.length);
  res.writeHead(answer.status, headers);
  res.end(answer.body);
});

// Live updates (WebSockets) pass straight through.
server.on('upgrade', (req, socket, head) => {
  const upstream = connect(Number(target.port), target.hostname, () => {
    const lines = [`${req.method} ${req.url} HTTP/1.1`, ...Object.entries({ ...req.headers, host: target.host }).map(([k, v]) => `${k}: ${v}`), '', ''];
    upstream.write(lines.join('\r\n'));
    upstream.write(head);
    socket.pipe(upstream).pipe(socket);
  });
  for (const s of [socket, upstream]) s.on('error', () => (socket.destroy(), upstream.destroy()));
});

// ---- Learning the application before visitors arrive

async function call(method, path, { json, token, cookie } = {}) {
  const headers = { 'user-agent': USER_AGENT, accept: 'application/json, text/html, */*' };
  if (json) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  if (cookie) headers.cookie = cookie;
  const body = json ? Buffer.from(JSON.stringify(json)) : Buffer.alloc(0);
  const answer = await forward(method, path, headers, body).catch(() => null);
  if (!answer) return null;
  const text = answer.body.toString('utf8');
  const visitor = brain.learnSignIn(method, path.split('?')[0], json ? JSON.stringify(json) : '', answer.status, answer.headers, String(answer.headers['content-type'] ?? '').includes('json') ? text : '');
  return { ...answer, text, visitor };
}

async function waitForApplication() {
  for (let i = 0; i < 180; i++) {
    if (await forward('GET', '/', { host: target.host }, Buffer.alloc(0)).then(() => true, () => false)) return true;
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

/** Addresses the application's own pages and scripts mention, and those in an API description. */
async function explore() {
  const home = await call('GET', '/');
  const scripts = [...(home?.text ?? '').matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]).filter((s) => s.startsWith('/') || !/^\w+:/.test(s));
  const texts = [home?.text ?? ''];
  for (const src of scripts.slice(0, 8)) {
    const script = await call('GET', src.startsWith('/') ? src : `/${src}`);
    if (script && script.status < 300) texts.push(script.text.slice(0, 8_000_000));
  }
  for (const path of ['/api-docs/swagger.json', '/swagger.json', '/openapi.json', '/v3/api-docs']) {
    const doc = await call('GET', path);
    const spec = doc && doc.status < 300 && parse(doc.text);
    for (const [route, methods] of Object.entries(spec?.paths ?? {}))
      for (const method of Object.keys(methods)) brain.learnTemplate(method.toUpperCase(), route.replace(/\{[^}]+\}/g, ':id'));
  }
  for (const route of settings.documented ?? []) brain.learnTemplate(route.method, route.path.replace(/\{[^}]+\}/g, ':id'));
  for (const text of texts) brain.learnFromText(text);
}

const REGISTER = ['/api/Users', '/api/users', '/api/register', '/api/auth/register', '/api/auth/signup', '/register', '/signup', '/api/signup', '/users'];
const SIGN_IN = ['/rest/user/login', '/api/login', '/api/auth/login', '/api/session', '/api/sessions', '/login', '/auth/login', '/api/users/login', '/api/token'];

/**
 * Two bait accounts with synthetic details, made through the application's own
 * registration, so the decoy knows records that belong to somebody. Best effort:
 * an application without open registration simply has none, and the decoy says so.
 */
const NO_SUCH_ID = '999999937';

/** Whether an answer holds a record: not empty, and not what a record that does not exist gets. */
function holdsRecord(answer, missing, id) {
  const text = String(answer.text ?? '');
  if (missing && missing.status < 300 && String(missing.text ?? '') === text.replaceAll(String(id), NO_SUCH_ID)) return false;
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return text.trim().length > 0;
  }
  const empty = (v) => v === null || v === '' || (Array.isArray(v) && v.length === 0) || (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0);
  if (empty(parsed)) return false;
  // {"status":"success","data":[]}: the wrapper is there, the record is not.
  if (typeof parsed === 'object' && !Array.isArray(parsed)) {
    const values = Object.values(parsed);
    const containers = values.filter((v) => v !== null && typeof v === 'object');
    if (containers.length && containers.every(empty)) return false;
  }
  return true;
}

async function bait() {
  const { surface, sessions, baits, templates, ownIds } = brain.state;
  const discovered = (pattern) => [...surface.keys()].filter((k) => k.startsWith('POST ') && pattern.test(k)).map((k) => k.slice(5));
  const registers = [...new Set([...discovered(/(register|sign-?up|users?)$/i), ...REGISTER])];
  const signIns = [...new Set([...discovered(/(login|sign-?in|session|token|auth)$/i), ...SIGN_IN])];
  for (let n = 0; n < 2; n++) {
    const handle = `${['alex', 'sam', 'jordan', 'riley', 'casey', 'morgan'][randomInt(6)]}.${randomBytes(2).toString('hex')}`;
    const email = `${handle}@${MAIL_DOMAIN}`;
    const password = `${randomBytes(9).toString('base64url')}1!`;
    const name = handle.split('.')[0].replace(/^./, (c) => c.toUpperCase());
    let made = false;
    for (const path of registers) {
      for (const json of [
        { email, password, passwordRepeat: password, username: email.split('@')[0], name },
        { email, password },
        { username: email.split('@')[0], email, password },
      ]) {
        const answer = await call('POST', path, { json });
        if (answer && answer.status < 300) {
          made = true;
          break;
        }
      }
      if (made) break;
    }
    if (!made) return;
    for (const path of signIns) {
      for (const json of [{ email, password }, { username: email.split('@')[0], password }]) {
        const answer = await call('POST', path, { json });
        if (answer?.visitor) {
          baits.push({ visitor: answer.visitor, token: [...sessions.entries()].find(([, v]) => v === answer.visitor)?.[0] });
          break;
        }
      }
      if (baits.length > n) break;
    }
  }
  // What each bait account owns, from its own answers, then confirmed address by address.
  const lists = [...surface.keys()].filter((k) => k.startsWith('GET ') && !k.includes(':id') && /^GET \/(api|rest)\//i.test(k)).slice(0, 25);
  for (const b of baits) {
    for (const key of lists) {
      const path = key.slice(4);
      const answer = await call('GET', path, { token: b.token });
      if (answer) brain.learnOwnership(b.visitor, 'GET', path, null, answer.status, answer.text);
    }
    for (const template of [...templates].filter((t) => /^\/(api|rest)\//i.test(t)).slice(0, 20)) {
      // Many applications answer 200 with nothing in it for a record that does not exist; such an answer proves no ownership.
      const missing = await call('GET', template.replace(':id', NO_SUCH_ID), { token: b.token });
      for (const id of [...(ownIds.get(b.visitor) ?? [])].slice(0, 6)) {
        const answer = await call('GET', template.replace(':id', encodeURIComponent(id)), { token: b.token });
        if (!answer || answer.status >= 300 || !holdsRecord(answer, missing, id)) continue;
        // An application that lets anyone open any record answers here too: what the record says about its owner decides.
        const named = brain.ownerIn(answer.text);
        if (named && named !== b.visitor) brain.learnOwnership(b.visitor, 'GET', template, id, answer.status, answer.text);
        else brain.confirmOwner(template, id, b.visitor);
      }
    }
  }
}

server.listen(Number(process.env.MONITOR_PORT || 8080), async () => {
  if (!(await waitForApplication())) {
    process.stderr.write('The application did not start\n');
    process.exit(1);
  }
  await explore().catch((e) => process.stderr.write(`Exploring: ${e.message}\n`));
  await bait().catch((e) => process.stderr.write(`Bait accounts: ${e.message}\n`));
  // Learning can make a fragile application fall over. Then it is not ready, and validation says so.
  if (!(await forward('GET', '/', { host: target.host }, Buffer.alloc(0)).then(() => true, () => false))) {
    process.stderr.write('The application stopped while the decoy was learning it\n');
    process.exit(1);
  }
  emit({ type: 'ready', port: 8080, learned: brain.summary() });
});
process.stdin.on('end', () => process.exit(0)).resume();
