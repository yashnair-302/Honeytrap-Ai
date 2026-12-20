// The only part of the hosted demo that outside traffic can reach. It asks for
// the shared password, then passes requests to the sites on this machine.
import { createHmac, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { connect } from 'node:net';

const COOKIE = 'honeytrap_access';
const DAY = 24 * 60 * 60 * 1000;
const same = (a, b) => {
  const [x, y] = [a, b].map((v) => createHmac('sha256', 'compare').update(String(v)).digest());
  return timingSafeEqual(x, y);
};
const escape = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const page = (message, next) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>HONEYTRAP AI</title><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c121d;color:#e9edf5;font:16px/1.5 system-ui,sans-serif}
form{width:min(22rem,calc(100vw - 3rem));display:grid;gap:1rem}h1{font-size:1.5rem;margin:0}p{margin:0;color:#9aa7bd}.bad{color:#ff7a6b}
label{display:grid;gap:.4rem}input,button{font:inherit;padding:.7rem .8rem;border-radius:6px;border:1px solid #26334a;background:#131b29;color:inherit}
button{background:#f5b301;border-color:#f5b301;color:#0c121d;font-weight:600;cursor:pointer}:focus-visible{outline:2px solid #f5b301;outline-offset:2px}</style></head>
<body><form method="post" action="/__login"><h1>HONEYTRAP AI</h1><p>This is a private team preview. Enter the password you were given.</p>${message ? `<p class="bad" role="alert">${escape(message)}</p>` : ''}
<input type="hidden" name="next" value="${escape(next)}"><label>Password<input type="password" name="password" autocomplete="current-password" required autofocus></label><button>Open</button></form></body></html>`;

/**
 * sites: { dashboard: { port, target, url }, shop: {...}, decoy: {...} }
 * Signing in happens on the dashboard. Its /__open/<site>/<path> links pass a
 * one-minute, single-use ticket to the other sites, which have other addresses.
 */
export function createGateway({ sites, password, originSecret, open = [], now = Date.now }) {
  // Derived from the password, so changing it signs everyone out.
  const key = scryptSync(password, 'honeytrap-gateway', 32);
  const sign = (text) => createHmac('sha256', key).update(text).digest('base64url');
  const issue = (kind, lifetime) => { const body = `${kind}.${now() + lifetime}.${randomUUID()}`; return `${body}.${sign(body)}`; };
  const valid = (token, kind) => {
    const [given, expires, id, signature] = String(token ?? '').split('.');
    return given === kind && Number(expires) > now() && same(signature, sign(`${given}.${expires}.${id}`));
  };
  const spent = new Map();
  const attempts = [];
  const setCookie = () => `${COOKIE}=${issue('session', DAY)}; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=None; Partitioned`;
  const local = (path) => (/^\/(?![/\\])[^\r\n\\]*$/.test(path ?? '') ? path : '/');

  const signedIn = (header) => {
    const cookies = (header ?? '').split(/; */);
    const rest = cookies.filter((c) => c && !c.startsWith(`${COOKIE}=`)).join('; ');
    return { ok: valid(cookies.find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1), 'session'), rest };
  };

  /** The dashboard's live updates: one address, the same checks as any request, then bytes both ways. */
  const upgrade = (name) => (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    const { ok, rest } = signedIn(req.headers.cookie);
    // An open site needs no preview password here either, or its live updates would never connect.
    if (name !== 'dashboard' || req.url !== '/api/ws' || (!ok && !open.includes(name)) || !same(req.headers['x-origin-secret'] ?? '', originSecret)) return socket.end('HTTP/1.1 401 Unauthorized\r\nconnection: close\r\n\r\n');
    const kept = ['origin', 'upgrade', 'connection', 'sec-websocket-key', 'sec-websocket-version', 'sec-websocket-extensions', 'sec-websocket-protocol'].filter((h) => req.headers[h]);
    const lines = [`GET ${req.url} HTTP/1.1`, `host: localhost:${sites[name].target}`, ...kept.map((h) => `${h}: ${req.headers[h]}`), ...(rest ? [`cookie: ${rest}`] : [])];
    const upstream = connect(sites[name].target, '127.0.0.1', () => {
      upstream.write(`${lines.join('\r\n')}\r\n\r\n`);
      upstream.write(head);
      upstream.pipe(socket).pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    for (const [a, b] of [[socket, upstream], [upstream, socket]]) a.on('close', () => b.destroy());
  };

  const handle = (name) => async (req, res) => {
    const send = (status, body, headers = {}) => res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', ...headers }).end(body);
    const go = (location, headers) => send(303, '', { location, ...headers });
    // Only the HTTPS server in front adds this secret.
    if (!same(req.headers['x-origin-secret'] ?? '', originSecret)) return send(403, 'Forbidden');
    const url = new URL(req.url, 'http://gateway');

    if (req.method === 'POST' && url.pathname === '/__login') {
      let text = '';
      for await (const chunk of req) { text += chunk; if (text.length > 2000) return send(413, 'Too large'); }
      const form = new URLSearchParams(text);
      const next = local(form.get('next'));
      while (attempts.length && attempts[0] < now() - 60_000) attempts.shift();
      if (attempts.length >= 20) return send(429, page('Too many attempts. Wait a minute and try again.', next));
      if (!same(form.get('password') ?? '', password)) { attempts.push(now()); return send(401, page('That password is not right.', next)); }
      return go(next, { 'set-cookie': setCookie() });
    }
    const ticket = url.searchParams.get('__ticket');
    if (ticket) {
      for (const [id, expires] of spent) if (expires < now()) spent.delete(id);
      const fresh = valid(ticket, `ticket-${name}`) && !spent.has(ticket);
      spent.set(ticket, now() + 60_000);
      url.searchParams.delete('__ticket');
      return go(local(url.pathname + url.search), fresh ? { 'set-cookie': setCookie() } : {});
    }
    const { ok, rest } = signedIn(req.headers.cookie);
    // A site listed in `open` is meant for the public: no password, no sign-in page, nothing named.
    if (!ok && !open.includes(name)) {
      if (url.pathname.startsWith('/api/')) return send(401, JSON.stringify({ error: 'Sign in to the preview first' }), { 'content-type': 'application/json' });
      return send(401, page('', local(url.pathname + url.search)));
    }
    const opening = name === 'dashboard' && url.pathname.match(/^\/__open\/(shop|decoy)(\/.*)?$/);
    if (opening) {
      const target = new URL(local(opening[2] ?? '/'), sites[opening[1]].url);
      target.searchParams.set('__ticket', issue(`ticket-${opening[1]}`, 60_000));
      return go(target.href);
    }

    const headers = { ...req.headers, host: `localhost:${sites[name].target}`, cookie: rest };
    for (const secret of ['x-origin-secret', 'connection', 'upgrade']) delete headers[secret];
    if (!headers.cookie) delete headers.cookie;
    const upstream = httpRequest({ host: '127.0.0.1', port: sites[name].target, method: req.method, path: req.url, headers }, (answer) => {
      res.writeHead(answer.statusCode, { ...answer.headers, 'x-robots-tag': 'noindex' });
      answer.pipe(res);
    });
    upstream.on('error', () => (res.headersSent ? res.destroy() : send(502, 'This site is temporarily unavailable. Please try again shortly.', { 'content-type': 'text/plain' })));
    res.on('close', () => upstream.destroy());
    req.pipe(upstream);
  };
  return Object.entries(sites).map(([name, { port }]) =>
    createServer((req, res) => void handle(name)(req, res).catch(() => res.destroy()))
      .on('upgrade', upgrade(name))
      .listen(port, '127.0.0.1'),
  );
}

if (import.meta.main) {
  const { DASHBOARD_URL, SHOP_URL, DECOY_URL, SITE_PASSWORD, ORIGIN_SECRET, PUBLIC_DECOY, OPEN_DASHBOARD } = process.env;
  if (!SITE_PASSWORD || SITE_PASSWORD.length < 12 || !ORIGIN_SECRET) throw new Error('SITE_PASSWORD (12 characters or more) and ORIGIN_SECRET are required');
  createGateway({
    password: SITE_PASSWORD,
    originSecret: ORIGIN_SECRET,
    // Set when the decoy is meant to be reachable by anyone, so real attack behaviour can be seen.
    // OPEN_DASHBOARD opens everything: the dashboard and the sample shop need no password either.
    open: OPEN_DASHBOARD === 'yes' ? ['dashboard', 'shop', 'decoy'] : PUBLIC_DECOY === 'yes' ? ['decoy'] : [],
    sites: {
      dashboard: { port: 8000, target: Number(process.env.DASHBOARD_PORT || 5000), url: DASHBOARD_URL },
      shop: { port: 8100, target: Number(process.env.SHOP_PORT || 5100), url: SHOP_URL },
      decoy: { port: 8200, target: Number(process.env.DECOY_PORT || 5200), url: DECOY_URL },
    },
  });
}
