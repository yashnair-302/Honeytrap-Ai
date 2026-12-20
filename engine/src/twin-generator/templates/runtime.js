// Shared runtime for generated decoys. Uses only Node built-ins so a decoy needs
// no packages. Events leave through stdout; the process never opens connections.
import { createHash, randomBytes, scryptSync, timingSafeEqual, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createShield } from './shield.js';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const read = (name) => readFileSync(join(here, name), 'utf8');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8' };
const MAX_BODY = 10_000;

function openDatabase() {
  const db = new DatabaseSync(process.env.DECOY_DATABASE || ':memory:');
  db.exec(read('schema.sql'));
  const seed = JSON.parse(read('seed.json'));
  for (const { table, rows } of seed.tables) {
    for (const row of rows) {
      const columns = Object.keys(row);
      db.prepare(`INSERT INTO ${table} (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`).run(...Object.values(row));
    }
  }
  const clean = (values) => values.map((v) => v === undefined ? null : typeof v === 'boolean' ? Number(v) : typeof v === 'string' ? v.slice(0, 200) : typeof v === 'object' && v !== null ? null : v);
  return {
    one: (sql, values = []) => db.prepare(sql).get(...clean(values)) ?? null,
    all: (sql, values = []) => db.prepare(sql).all(...clean(values)),
    run: (sql, values = []) => { db.prepare(sql).run(...clean(values)); },
  };
}

export function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(':');
  return typeof password === 'string' && password.length < 200 && timingSafeEqual(Buffer.from(hash, 'hex'), scryptSync(password, salt, 32));
}

/** Applies the generated monitoring rules to one request and reports it. */
function createMonitor(db, rules, emit) {
  const history = new Map();
  const recent = (key, entry, windowSeconds) => {
    const now = Date.now();
    const list = [...(history.get(key) ?? []), { ...entry, at: now }].filter((e) => now - e.at < windowSeconds * 1000).slice(-200);
    if (history.size > 5000) history.clear();
    history.set(key, list);
    return list;
  };
  /** Whose record an address names. Asked before the request is carried out, because that may delete the record. */
  const ownerOf = (endpoint, params) => {
    const rule = rules.find((r) => r.template === 'CROSS_ACCOUNT_ACCESS' && r.endpoints.includes(endpoint));
    const target = rule ? (params[rule.parameter] ?? null) : null;
    const row = rule && db.one(`SELECT ${rule.ownerColumn} AS owner FROM ${rule.table} WHERE ${rule.keyColumn} = ?`, [target]);
    return { target, owner: row?.owner ?? null };
  };
  const monitor = (request) => {
    const indicators = [];
    const { target, owner } = request.record;
    // A signed-in visitor stays the same visitor when the address changes.
    const who = request.actor ?? `anonymous|${request.ip}`;
    const path = request.path.toLowerCase().replace(/\/{2,}/g, '/');
    for (const rule of rules) {
      const applies = rule.endpoints ? rule.endpoints.includes(request.endpoint) : true;
      if (rule.template === 'CROSS_ACCOUNT_ACCESS' && applies) {
        // Without a session it counts only when the record was really handed over.
        if (owner && owner !== request.actor && (request.actor || request.status === 200)) indicators.push(rule);
      } else if (rule.template === 'IDENTIFIER_ENUMERATION' && applies && request.actor && request.params[rule.parameter]) {
        // Looking through one's own records is what customers do, so only other identifiers count.
        if (owner === request.actor) continue;
        const ids = recent(`${rule.id}|${who}`, { id: request.params[rule.parameter] }, rule.windowSeconds);
        if (new Set(ids.map((e) => e.id)).size >= rule.threshold) indicators.push(rule);
      } else if (rule.template === 'REPEATED_DENIAL' && !rule.ignoredEndpoints.includes(request.endpoint) && (request.status === 401 || request.status === 403)) {
        if (recent(`${rule.id}|${who}`, {}, rule.windowSeconds).length >= rule.threshold) indicators.push(rule);
      } else if (rule.template === 'ADMIN_PROBE') {
        // An administrator doing their job is not a probe.
        if (request.role !== rule.role && (rule.endpoints.includes(request.endpoint) || rule.prefixes.some((p) => path === p || path.startsWith(`${p}/`)))) indicators.push(rule);
      } else if (rule.template === 'SUSPICIOUS_INPUT') {
        if (request.probe) indicators.push(rule);
      } else if (rule.template === 'UNKNOWN_ENDPOINT' && !request.endpoint && (path.startsWith('/api/') || rule.paths.some((p) => path.startsWith(p)))) indicators.push(rule);
    }
    if (!request.endpoint && !indicators.length) return indicators;
    emit({
      event_id: `evt_${randomUUID().slice(0, 12)}`,
      timestamp: new Date().toISOString(),
      method: request.method,
      path: request.path.slice(0, 200),
      endpoint: request.endpoint,
      source_ip: request.ip,
      user_agent: request.userAgent,
      actor: request.actor,
      target_resource: target,
      expected_owner: owner,
      http_status: request.status,
      indicators: indicators.map((r) => ({ rule: r.id, template: r.template, severity: r.severity, ...(r.template === 'SUSPICIOUS_INPUT' && { kind: request.probe }) })),
      ...(request.validation && { validation: true }),
    });
    return indicators;
  };
  return { monitor, ownerOf };
}

const hashPassword = (password) => {
  const salt = randomBytes(16).toString('hex');
  return `${salt}:${scryptSync(password, salt, 32).toString('hex')}`;
};

// Shapes of common attack input, most specific first. Only the kind is reported, never the text.
// Each one needs the structure of an attack, not just a character: O'Connor and "salt; pepper" are ordinary.
const SHAPES = [
  ['NOSQL_INJECTION', /\[\$\w+\]|"\$(?:gt|gte|lt|lte|ne|nin?|in|or|and|where|regex|exists)"\s*:/i],
  ['SSRF', /^\s*(?:https?|gopher|dict|ftp):\/\/(?:localhost|127\.|0\.0\.0\.0|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|\[::1?\])|\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b/i],
  ['PATH_TRAVERSAL', /(?:^|[\\/=])\.\.(?:[\\/]|$)|\/etc\/(?:passwd|shadow|hosts)\b|\bwin\.ini\b|^\s*file:\/\//i],
  ['CROSS_SITE_SCRIPTING', /<\s*script\b|<\s*\/?\s*\w+[^>]*\bon\w{3,}\s*=|<\s*(?:iframe|object|embed)\b|\bjavascript:\s*\S|\bon(?:error|load)\s*=/i],
  ['TEMPLATE_INJECTION', /\{\{[^{}]{1,80}\}\}|\$\{[^{}]{1,80}\}|<%=?|\$\{jndi:/i],
  ['COMMAND_INJECTION', /(?:;|\||&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh|ping|sleep|powershell|cmd)\b(?!\s+[a-z]+(?:\s|$))/i],
  ['SQL_INJECTION', /['"`)]\s*(?:or|and)\s+(?:not\s+)?['"`(]*\w*['"`)]*\s*(?:=|<|>|\blike\b|\bis\b|\bbetween\b)|[\w'")]\s+(?:or|and)\s+(['"]?)(\w+)\1\s*=\s*\1\2\b|\d\s+(?:or|and)\s+\d+\s*=\s*\d+|['"]\s*\|\||\bunion\s+(?:all\s+)?select\b\s*(?:[\w*'"@()]+\s*,|null\b|\d|.*\bfrom\b)|['"`]\s*;\s*(?:drop|delete|insert|update|select|exec|shutdown)\b|['"`)\d]\s*(?:--|#|\/\*)\s*$|\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(/i],
];
const SECRET_FIELD = /pass|secret|token|pin\b/i;

/** Undoes percent-encoding, also when it was applied twice or is partly broken. */
function decoded(text) {
  let now = text;
  for (let i = 0; i < 3; i++) {
    const next = now.replace(/(?:%[0-9a-f]{2})+/gi, (run) => { try { return decodeURIComponent(run); } catch { return unescape(run); } });
    if (next === now) break;
    now = next;
  }
  return now.replace(/\0/g, '');
}

/** What kind of attack a request carries, or null. Passwords are skipped: people may use any characters in them. */
export function probeKind(url, body = '') {
  const mark = url.indexOf('?');
  const path = decoded(mark < 0 ? url : url.slice(0, mark));
  const values = [path, ...path.split('/')];
  if (mark >= 0) for (const pair of url.slice(mark + 1).split('&')) {
    const [name, ...rest] = pair.replaceAll('+', ' ').split('=');
    if (!SECRET_FIELD.test(name)) values.push(decoded(name), decoded(rest.join('=')));
  }
  const collect = (value, name = '') => {
    if (SECRET_FIELD.test(name) && typeof value !== 'object') return;
    if (typeof value === 'string') values.push(value, decoded(value));
    else if (value && typeof value === 'object') for (const [key, inner] of Object.entries(value)) { if (key.startsWith('$')) values.push(`"${key}":`); collect(inner, Array.isArray(value) ? name : key); }
  };
  if (body) { try { collect(JSON.parse(body)); } catch { values.push(decoded(body.replaceAll('+', ' '))); } }
  // Comments are a common way to hide the spaces in SQL.
  const plain = values.flatMap((v) => (v.includes('/*') ? [v, v.replace(/\/\*.*?\*\//g, ' ')] : [v]));
  return SHAPES.find(([, shape]) => plain.some((v) => shape.test(v.slice(0, 2000))))?.[0] ?? null;
}

/**
 * The shield asks a live decoy's brain which address a path belongs to, who owns a record and
 * who is an administrator. A written decoy knows all three from its own routes and records.
 */
function shieldFor(db, compiled, rules, principal, ownerOf) {
  const templateOf = (pathname) => {
    const route = compiled.find((r) => r.pattern.test(pathname));
    if (!route) return { template: pathname, id: null };
    const id = Object.values(pathname.match(route.pattern).groups ?? {})[0] ?? null;
    return { template: route.path.replace(/:\w+/g, ':id'), id: id === null ? null : decodeURIComponent(id) };
  };
  const owners = {
    get(key) {
      const at = key.lastIndexOf('|');
      const template = key.slice(0, at);
      const route = compiled.find((r) => r.path.replace(/:\w+/g, ':id') === template && rules.some((x) => x.template === 'CROSS_ACCOUNT_ACCESS' && x.endpoints.includes(`${r.method} ${r.path}`)));
      if (!route) return undefined;
      const [name] = route.path.match(/:(\w+)/)?.slice(1) ?? [];
      return ownerOf(`${route.method} ${route.path}`, { [name]: key.slice(at + 1) }).owner ?? undefined;
    },
  };
  const roles = { get: (visitor) => (visitor ? (db.one(principal.sql, [visitor])?.role ?? undefined) : undefined) };
  let active = [];
  try {
    active = JSON.parse(readFileSync(join(here, 'shield.json'), 'utf8'));
  } catch { /* No rule has been approved for this decoy. */ }
  return createShield({ templateOf, state: { ownerOf: owners, roles } }, { active });
}

export function startDecoy({ cookie, login, register, principal, routes, rules }) {
  const db = openDatabase();
  const sessions = new Map();
  const emit = (event) => process.stdout.write(`${JSON.stringify({ type: 'event', event })}\n`);
  const { monitor, ownerOf } = createMonitor(db, rules, emit);
  const compiled = routes.map((r) => ({ ...r, pattern: new RegExp(`^${r.path.replace(/:(\w+)/g, '(?<$1>[^/]+)')}/?$`) }));
  const shield = shieldFor(db, compiled, rules, principal, ownerOf);
  const KEY = process.env.VALIDATION_KEY || null;
  const REPORT = KEY ? `/${createHash('sha256').update(`report:${KEY}`).digest('hex').slice(0, 24)}` : null;

  const server = createServer(async (req, res) => {
    let pathname = '/';
    try {
      ({ pathname } = new URL(req.url, 'http://decoy'));
    } catch { /* A malformed address is treated as the home page. */ }
    let text = '';
    const probe = () => probeKind(req.url.slice(0, 4000), text);
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers });
      res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    };
    const token = (req.headers.cookie ?? '').split('; ').find((c) => c.startsWith(`${cookie}=`))?.slice(cookie.length + 1);
    const accountId = sessions.get(token);
    const account = accountId ? db.one(principal.sql, [accountId]) : null;
    const route = compiled.find((r) => r.method === req.method && r.pattern.test(pathname));
    const params = route ? Object.fromEntries(Object.entries(pathname.match(route.pattern).groups ?? {}).map(([k, v]) => { try { return [k, decodeURIComponent(v)]; } catch { return [k, v]; } })) : {};
    const record = route ? ownerOf(`${route.method} ${route.path}`, params) : { target: null, owner: null };
    const query = Object.fromEntries(new URLSearchParams(req.url.split('?').slice(1).join('?')));
    const validation = Boolean(KEY) && req.headers['x-validation-key'] === KEY;
    const report = (status, actor = accountId ?? null) => {
      const indicators = monitor({
        record,
        method: req.method, path: pathname, endpoint: route ? `${route.method} ${route.path}` : null, params, status, actor, role: account?.role, probe: probe(),
        ip: req.socket.remoteAddress, userAgent: String(req.headers['user-agent'] ?? '').slice(0, 160), validation,
      });
      // The validation checks are not visitors, so they teach the shield nothing.
      if (validation) return;
      const seen = { method: req.method, pathname, url: req.url, sentText: text, visitor: actor, ip: req.socket.remoteAddress, status };
      shield.answered(seen, status);
      const proposed = shield.propose(shield.learn(seen, indicators.map((r) => ({ template: r.template }))));
      if (proposed) process.stdout.write(`${JSON.stringify({ type: 'shield', proposed: proposed.id, kind: proposed.kind, passed: proposed.proof.passed })}\n`);
    };
    if (validation && pathname === REPORT) return send(200, { shield: shield.summary() });
    // A person's decision about a rule, sent by the platform, which holds the validation key.
    if (validation && pathname === `${REPORT}/shield` && req.method === 'POST') {
      let sent = '';
      for await (const chunk of req) if ((sent += chunk).length > MAX_BODY) return send(400, { error: 'Invalid request' });
      let decision = {};
      try {
        decision = JSON.parse(sent);
      } catch { /* An unreadable decision decides nothing. */ }
      const done = decision.decision === 'approve' ? shield.approve(String(decision.id)) : shield.withdraw(String(decision.id));
      return send(done ? 200 : 409, { done, shield: shield.summary() });
    }

    if (!route) {
      report(404);
      if (pathname.startsWith('/api/') || req.method !== 'GET') return send(404, { error: 'Not found' });
      const name = /^\/(app\.css|client\.js|renderer\.js|site\.json|pages\/\w+\.json)$/.test(pathname) ? pathname.slice(1) : 'index.html';
      const extension = name.slice(name.lastIndexOf('.'));
      return send(200, read(`public/${name}`), { 'content-type': TYPES[extension], 'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors " + (process.env.FRAME_ANCESTORS || "'none'") });
    }

    let body = {};
    if (req.method !== 'GET') {
      try {
        // Read past the limit without keeping the data, so the visitor still gets an answer.
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 1_000_000) return req.destroy();
          if (size <= MAX_BODY) text += chunk;
        }
        if (size > MAX_BODY) throw new Error('too large');
        body = text ? JSON.parse(text) : {};
        if (typeof body !== 'object' || body === null || Array.isArray(body)) throw new Error('not an object');
      } catch {
        report(400);
        return send(400, { error: 'Invalid request' });
      }
    }
    const finish = (status, payload, headers, actor) => { report(status, actor); send(status, payload, headers); };
    // The shield answers before the application does, with the plain refusal any application gives.
    const stopped = validation ? null : shield.check({ method: req.method, pathname, url: req.url, sentText: text, visitor: accountId ?? null, ip: req.socket.remoteAddress });
    if (stopped) {
      process.stdout.write(`${JSON.stringify({ type: 'shield', rule: stopped.rule.id, reason: stopped.reason, method: req.method, path: pathname.slice(0, 200) })}\n`);
      return send(403, { error: 'Forbidden' });
    }
    try {
      if (route.kind === 'login') {
        const match = db.one(login.sql, [String(body[login.identityField] ?? '').trim().toLowerCase()]);
        if (!match || !verifyPassword(body[login.passwordField], match.secret)) return finish(401, { error: login.message });
        const session = randomBytes(24).toString('hex');
        if (sessions.size > 2000) sessions.clear();
        sessions.set(session, match.id);
        return finish(200, route.handle({ db, params, query, body, account: db.one(principal.sql, [match.id]) }), { 'set-cookie': `${cookie}=${session}; Path=/; HttpOnly; SameSite=Strict` }, match.id);
      }
      if (route.kind === 'register') {
        const identity = String(body[login.identityField] ?? '').trim().toLowerCase();
        const password = body[register.passwordField];
        const complete = register.columns.every((c) => c.from !== 'body' || (typeof body[c.field] === 'string' && body[c.field].trim()));
        if (!complete || typeof password !== 'string' || password.length < 8 || password.length > 200) return finish(400, { error: register.invalid });
        if (db.one(login.sql, [identity])) return finish(409, { error: register.taken });
        const id = register.prefix + randomBytes(6).toString('hex');
        const value = (c) => c.from === 'id' ? id : c.from === 'secret' ? hashPassword(password) : c.from === 'now' ? new Date().toISOString() : c.from === 'value' ? c.value : c.field === login.identityField ? identity : body[c.field].trim();
        db.run(register.sql, register.columns.map(value));
        const created = db.one(principal.sql, [id]);
        const payload = route.handle({ db, params, query, body, account: created });
        if (Boolean(process.env.VALIDATION_KEY) && req.headers['x-validation-key'] === process.env.VALIDATION_KEY) {
          db.run(register.undo, [id]);
          return finish(register.status, payload);
        }
        const session = randomBytes(24).toString('hex');
        if (sessions.size > 2000) sessions.clear();
        sessions.set(session, id);
        return finish(register.status, payload, { 'set-cookie': `${cookie}=${session}; Path=/; HttpOnly; SameSite=Strict` }, id);
      }
      if (route.kind === 'logout') {
        sessions.delete(token);
        return finish(200, { ok: true }, { 'set-cookie': `${cookie}=; Path=/; Max-Age=0` });
      }
      if (route.auth && !account) return finish(401, { error: 'Please sign in to continue' });
      if (route.role && account.role !== route.role) return finish(403, { error: 'You do not have access to this area' });
      const payload = route.handle({ db, params, query, body, account });
      if (payload?.$document) { report(200); return send(200, 'This document is part of a demonstration. It contains nothing confidential.\n', { 'content-type': 'text/plain; charset=utf-8' }); }
      return payload === null ? finish(404, { error: route.missing }) : finish(200, payload);
    } catch (error) {
      process.stderr.write(`${error.message}\n`);
      return finish(500, { error: 'Something went wrong' });
    }
  });
  server.listen(Number(process.env.PORT || 0), process.env.HOST || '127.0.0.1', () => process.stdout.write(`${JSON.stringify({ type: 'ready', port: server.address().port })}\n`));
}

/** Which field carried the attack, such as query.q or body.email, so that it can be tested again. Null when unclear. */
export function probeField(url, body = '') {
  const mark = url.indexOf('?');
  if (mark >= 0)
    for (const pair of url.slice(mark + 1).split('&')) {
      const [name, ...rest] = pair.replaceAll('+', ' ').split('=');
      if (name && !SECRET_FIELD.test(name) && probeKind(`/?x=${rest.join('=')}`)) return `query.${decoded(name)}`;
    }
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
      for (const [name, value] of Object.entries(parsed)) if (typeof value === 'string' && !SECRET_FIELD.test(name) && probeKind('/', JSON.stringify({ x: value }))) return `body.${name}`;
  } catch {}
  return probeKind(mark < 0 ? url : url.slice(0, mark)) ? 'path' : null;
}
